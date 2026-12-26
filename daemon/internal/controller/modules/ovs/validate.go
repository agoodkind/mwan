package ovs

// Pre-install OpenFlow validation substitutes deterministic sample values for
// runtime placeholders, compiles every flow and group bucket through
// libopenvswitch, and rejects duplicate table/priority/match rules before
// bridge setup or daemon reload touches the switch.
//
// Example:
//
//	Input:  ovsconfig.Config containing ${dhcpv4:isp} and ${link-mtu:p0}
//	Output: nil error when every rule compiles cleanly with unique matches

import (
	"context"
	"fmt"
	"log/slog"
	"strconv"
	"strings"

	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	sampleLinkMTUBytes      = 1514
	sampleIPv4OctetLimit    = 250
	sampleByteMask          = 0xff
	sampleByteShift         = 8
	sampleNextHopIPv4Class  = 1
	sampleNextHopIPv6Class  = 2
	sampleRouteNextHopClass = 3
	sampleLocalMACClass     = 4
)

// ValidateConfig compiles all configured OpenFlow rules and group buckets
// using deterministic sample values for runtime placeholders and checks for
// duplicate table, priority, and match rules.
//
// Both mwan-daemon check-network and runtime config loading call
// ValidateConfig so malformed rules, unknown ports, missing protocol
// prerequisites, and conflicting matches fail before switch installation.
//
// Example:
//
//	Input:  ovsconfig.Config with an unknown output port "ghost0"
//	Output: wrapped error identifying the failing OpenFlow rule
func ValidateConfig(ctx context.Context, config ovsconfig.Config) error {
	if config.OpenFlow == nil {
		return nil
	}

	sampled := cloneOVSConfig(config)
	binder := newSamplePlaceholderBinder()

	if err := binder.apply(sampled.OpenFlow); err != nil {
		slog.ErrorContext(ctx, "Invalid OpenFlow placeholder", "err", err)

		return fmt.Errorf("bind sample OpenFlow placeholders: %w", err)
	}

	if _, err := ovsconfig.RuleCookies(sampled.OpenFlow.Flows); err != nil {
		slog.ErrorContext(ctx, "OpenFlow rule cookie collision", "err", err)

		return fmt.Errorf("identify configured OpenFlow rules: %w", err)
	}

	return validateCompiledRules(ctx, sampled, true)
}

type samplePlaceholderBinder struct {
	connectionIndices map[string]int
	templateIndices   map[ovsconfig.ForEachRoute]int
}

func newSamplePlaceholderBinder() *samplePlaceholderBinder {
	return &samplePlaceholderBinder{
		connectionIndices: make(map[string]int),
		templateIndices:   make(map[ovsconfig.ForEachRoute]int),
	}
}

func (binder *samplePlaceholderBinder) connectionIndex(connectionID string) int {
	if index, found := binder.connectionIndices[connectionID]; found {
		return index
	}

	index := len(binder.connectionIndices) + 1
	binder.connectionIndices[connectionID] = index

	return index
}

func (binder *samplePlaceholderBinder) templateIndex(template ovsconfig.ForEachRoute) int {
	if index, found := binder.templateIndices[template]; found {
		return index
	}

	index := len(binder.templateIndices) + 1
	binder.templateIndices[template] = index

	return index
}

func (binder *samplePlaceholderBinder) apply(settings *ovsconfig.OpenFlowConfig) error {
	for index := range settings.Flows {
		flow := &settings.Flows[index]
		replace := func(target *string) error {
			return binder.replaceString(target, flow.ForEachRoute)
		}

		if err := visitMatchPlaceholderStrings(flow.Match, replace); err != nil {
			return err
		}

		if err := visitActionPlaceholderStrings(flow.Actions, replace); err != nil {
			return err
		}

		replaceSampleFrameSizes(flow.Actions)
	}

	replaceBucket := func(target *string) error {
		return binder.replaceString(target, nil)
	}

	for groupIndex := range settings.Groups {
		for bucketIndex := range settings.Groups[groupIndex].Buckets {
			actions := settings.Groups[groupIndex].Buckets[bucketIndex].Actions
			if err := visitActionPlaceholderStrings(actions, replaceBucket); err != nil {
				return err
			}

			replaceSampleFrameSizes(actions)
		}
	}

	return nil
}

func (binder *samplePlaceholderBinder) replaceString(
	target *string,
	template *ovsconfig.ForEachRoute,
) error {
	value := *target
	if !strings.Contains(value, "${") && !strings.Contains(value, "}") {
		return nil
	}

	if value == ovsconfig.PlaceholderRoutePrefix ||
		value == ovsconfig.PlaceholderRouteAddr ||
		value == ovsconfig.PlaceholderRouteNextHopMAC {
		return binder.replaceRoutePlaceholder(target, value, template)
	}

	ref, hasPrefix := strings.CutPrefix(value, "${")
	ref, hasSuffix := strings.CutSuffix(ref, "}")
	if !hasPrefix || !hasSuffix || strings.ContainsAny(ref, "{}") {
		return errLeaseOperand
	}

	kind, connectionID, hasSeparator := strings.Cut(ref, ":")
	if !hasSeparator || connectionID == "" {
		return errLeaseOperand
	}

	index := binder.connectionIndex(connectionID)

	switch leaseKind(kind) {
	case ipv4Lease:
		*target = sampleIPv4Address(index)
	case ipv6Delegation:
		*target = fmt.Sprintf("2001:db8:%x::/56", index)
	case ipv4NextHopMAC:
		*target = sampleMACAddress(sampleNextHopIPv4Class, index)
	case ipv6NextHopMAC:
		*target = sampleMACAddress(sampleNextHopIPv6Class, index)
	case localMAC:
		*target = sampleMACAddress(sampleLocalMACClass, index)
	default:
		return errLeaseOperand
	}

	return nil
}

func (binder *samplePlaceholderBinder) replaceRoutePlaceholder(
	target *string,
	value string,
	template *ovsconfig.ForEachRoute,
) error {
	if template == nil {
		return errLeaseOperand
	}

	index := binder.templateIndex(*template)

	switch value {
	case ovsconfig.PlaceholderRoutePrefix:
		switch template.Family {
		case ovsconfig.RouteFamilyIPv4:
			*target = sampleRouteIPv4Address(index) + "/32"
		case ovsconfig.RouteFamilyIPv6:
			*target = fmt.Sprintf("2001:db8:100:%x::/64", index)
		default:
			return errLeaseOperand
		}
	case ovsconfig.PlaceholderRouteAddr:
		switch template.Family {
		case ovsconfig.RouteFamilyIPv4:
			*target = sampleRouteIPv4Address(index)
		case ovsconfig.RouteFamilyIPv6:
			*target = fmt.Sprintf("2001:db8:100::%x", index)
		default:
			return errLeaseOperand
		}
	case ovsconfig.PlaceholderRouteNextHopMAC:
		*target = sampleMACAddress(sampleRouteNextHopClass, index)
	default:
		return errLeaseOperand
	}

	return nil
}

func sampleRouteIPv4Address(index int) string {
	if index <= sampleIPv4OctetLimit {
		return "198.51.100." + strconv.Itoa(index)
	}

	offset := index - sampleIPv4OctetLimit - 1
	third := offset / sampleIPv4OctetLimit
	fourth := (offset % sampleIPv4OctetLimit) + 1

	return fmt.Sprintf("100.65.%d.%d", third, fourth)
}

func sampleIPv4Address(index int) string {
	if index <= sampleIPv4OctetLimit {
		return "192.0.2." + strconv.Itoa(index)
	}

	offset := index - sampleIPv4OctetLimit - 1
	third := offset / sampleIPv4OctetLimit
	fourth := (offset % sampleIPv4OctetLimit) + 1

	return fmt.Sprintf("100.64.%d.%d", third, fourth)
}

func sampleMACAddress(class byte, index int) string {
	high := byte((index >> sampleByteShift) & sampleByteMask)
	low := byte(index & sampleByteMask)

	return fmt.Sprintf("02:00:00:%02x:%02x:%02x", class, high, low)
}

func replaceSampleFrameSizes(actions []ovsconfig.Action) {
	for index := range actions {
		action := &actions[index]
		if action.CheckPktLarger != nil && action.CheckPktLarger.Bytes.LinkMTU != "" {
			action.CheckPktLarger.Bytes = ovsconfig.FrameSize{
				Bytes:   sampleLinkMTUBytes,
				LinkMTU: "",
			}
		}

		if action.Clone != nil {
			replaceSampleFrameSizes(action.Clone.Actions)
		}
	}
}

func checkFlowDuplicate(
	ctx context.Context,
	seen map[flowIdentity][]ovsconfig.Flow,
	flow ovsconfig.Flow,
	identity flowIdentity,
) error {
	for _, existing := range seen[identity] {
		if mutuallyExclusiveConditions(existing.Condition, flow.Condition) {
			continue
		}

		dupErr := fmt.Errorf("%w: %q and %q", errDuplicateFlow, existing.Name, flow.Name)
		slog.ErrorContext(
			ctx,
			"Duplicate OpenFlow rule",
			"first",
			existing.Name,
			"second",
			flow.Name,
			"err",
			dupErr,
		)

		return dupErr
	}

	seen[identity] = append(seen[identity], flow)

	return nil
}

func mutuallyExclusiveConditions(left *ovsconfig.Condition, right *ovsconfig.Condition) bool {
	if left == nil || right == nil || left.Family != right.Family {
		return false
	}

	if left.HealthyConnection != "" && left.HealthyConnection == right.UnhealthyConnection {
		return true
	}

	return left.UnhealthyConnection != "" && left.UnhealthyConnection == right.HealthyConnection
}
