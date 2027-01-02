package ovs

// Lease binding replaces DHCP and next-hop placeholders before OpenFlow
// compilation. Each dynamic value resolves to known, pending, or withdrawn so
// installed switch rules stay intact while a value is pending and are removed
// only after a confirmed withdrawal.
//
// Example:
//
//	${dhcpv4:wan-a} -> 192.0.2.9 (known)
//	acquiring lease -> omitted from desired set with state pending

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"
	"time"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// LiveValueState classifies whether a dynamic OVS rule value is resolved,
// temporarily pending, or confirmed withdrawn.
type LiveValueState uint8

// Dynamic live-value states used for OpenFlow rule compilation.
const (
	// LiveValuePending means the value is not yet known or is temporarily
	// unresolved without a confirmed withdrawal event.
	LiveValuePending LiveValueState = iota
	// LiveValueKnown means a valid, unexpired value is available to bind.
	LiveValueKnown
	// LiveValueWithdrawn means a confirmed event removed or invalidated the
	// value, such as lease expiry, DHCP NAK, prefix withdrawal, or link loss.
	LiveValueWithdrawn
)

// String returns a human-readable label for state.
//
// Callstack: logging > OVS > [live value label]
//
// Called by:
//
//	diagnostics, alerts, and unit tests
//
// What it does:
//  1. Maps each LiveValueState to a short label.
//
// Example:
//
//	LiveValuePending.String() returns "pending".
func (state LiveValueState) String() string {
	switch state {
	case LiveValuePending:
		return "pending"
	case LiveValueKnown:
		return "known"
	case LiveValueWithdrawn:
		return "withdrawn"
	default:
		return startupStateUnknown
	}
}

// Omission reasons reported when required live values are unavailable.
const (
	OmitReasonNoLease        = "no lease"
	OmitReasonNoPrefix       = "no delegated prefix"
	OmitReasonNoNextHop      = "no next-hop hardware address"
	OmitReasonNoLocalMAC     = "no local hardware address"
	OmitReasonAmbiguous      = "ambiguous live value"
	OmitReasonPrefixTooSmall = "delegated prefix too small"
)

// OmittedRule describes an OpenFlow flow, group bucket, or NPTv6 mapping that
// could not be compiled because a required live value was unavailable.
type OmittedRule struct {
	Rule       string
	Connection string
	Family     string
	Reason     string
	State      LiveValueState

	flowCookie uint64
	flowTable  uint8
	groupID    uint32
	bucketID   uint32
	isBucket   bool
	isMapping  bool
}

var (
	errLeaseOperand        = errors.New("expected a complete runtime placeholder operand")
	errLeaseMissing        = errors.New("connection lacks a valid matching DHCP assignment")
	errLeaseAmbiguous      = errors.New("connection has multiple distinct valid DHCP assignments")
	errIndirectLeaseBucket = errors.New(
		"an indirect group bucket cannot reference runtime placeholders",
	)
)

type leaseValues struct {
	connections    map[string]wanstate.ConnectionState
	now            time.Time
	lookupLocalMAC lookupLocalMACFunc
}

type leaseKind string

const (
	ipv4Lease      leaseKind = "dhcpv4"
	ipv6Delegation leaseKind = "dhcpv6-pd"

	familyIPv4Name = "ipv4"
	familyIPv6Name = "ipv6"
)

type resolvedLease struct {
	state     LiveValueState
	ambiguous bool
	prefix    netip.Prefix
}

type resolvedConnectionLeases struct {
	ipv4      resolvedLease
	ipv6PD    resolvedLease
	ipv4NHMAC resolvedMAC
	ipv6NHMAC resolvedMAC
	localMAC  resolvedMAC
}

func (k leaseKind) family() string {
	switch k {
	case ipv4Lease, ipv4NextHopMAC:
		return familyIPv4Name
	case ipv6Delegation, ipv6NextHopMAC:
		return familyIPv6Name
	case localMAC:
		return ""
	default:
		return ""
	}
}

func (k leaseKind) missingReason() string {
	switch k {
	case ipv4Lease:
		return OmitReasonNoLease
	case ipv6Delegation:
		return OmitReasonNoPrefix
	case ipv4NextHopMAC, ipv6NextHopMAC:
		return OmitReasonNoNextHop
	case localMAC:
		return OmitReasonNoLocalMAC
	default:
		return OmitReasonNoLease
	}
}

type acquisitionState string

const (
	acquisitionExpired          acquisitionState = "expired"
	acquisitionRecoveryRejected acquisitionState = "recovery-rejected"
	acquisitionNAK              acquisitionState = "nak"
	acquisitionRejected         acquisitionState = "rejected"
	acquisitionWithdrawn        acquisitionState = "withdrawn"
	acquisitionStatic           acquisitionState = "static"
	acquisitionPartial          acquisitionState = "partial"
	acquisitionBound            acquisitionState = "bound"
)

func isWithdrawnAcquisition(kind leaseKind, acquisition string, validity string) bool {
	if validity == string(acquisitionExpired) || validity == "invalid" {
		return true
	}

	switch acquisitionState(acquisition) {
	case acquisitionExpired,
		acquisitionRecoveryRejected,
		acquisitionNAK,
		acquisitionRejected,
		acquisitionWithdrawn,
		acquisitionStatic,
		acquisitionBound:
		return true
	case acquisitionPartial:
		return kind == ipv6Delegation
	default:
		return false
	}
}

func hasExpiredOrInvalidAssignment(
	assignments []interfaceintent.Assignment,
	required interfaceintent.AssignmentKind,
	now time.Time,
) bool {
	for _, assignment := range assignments {
		if assignment.Kind != required {
			continue
		}

		if !assignment.Valid {
			return true
		}

		if deadline := assignment.ValidUntil; deadline != nil && !deadline.IsZero() &&
			!now.Before(*deadline) {
			return true
		}
	}

	return false
}

func (v leaseValues) classifyMissingLease(kind leaseKind, id string) LiveValueState {
	conn, exists := v.connections[id]
	if !exists {
		return LiveValuePending
	}

	if conn.LinkState == "absent" {
		return LiveValueWithdrawn
	}

	familyState := conn.IPv4
	required := interfaceintent.AssignmentDHCPv4
	if kind == ipv6Delegation {
		familyState = conn.IPv6
		required = interfaceintent.AssignmentDHCPv6IAPD
	}

	if isWithdrawnAcquisition(kind, familyState.Acquisition, familyState.AssignmentValid) {
		return LiveValueWithdrawn
	}

	if hasExpiredOrInvalidAssignment(familyState.Assignments, required, v.now) {
		return LiveValueWithdrawn
	}

	return LiveValuePending
}

func (v leaseValues) resolveState(kind leaseKind, connectionID string) resolvedLease {
	prefix, err := v.assignment(kind, connectionID)
	if err == nil {
		return resolvedLease{state: LiveValueKnown, ambiguous: false, prefix: prefix}
	}

	if unavailable, ok := errors.AsType[unavailableLeaseError](err); ok {
		return resolvedLease{
			state:     unavailable.state,
			ambiguous: errors.Is(unavailable.reason, errLeaseAmbiguous),
			prefix:    netip.Prefix{},
		}
	}

	return resolvedLease{
		state:     v.classifyMissingLease(kind, connectionID),
		ambiguous: false,
		prefix:    netip.Prefix{},
	}
}

func resolveLeaseSnapshot(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
) map[string]resolvedConnectionLeases {
	return resolveLeaseSnapshotWithLookup(connections, now, nil, nil)
}

func resolveLeaseSnapshotWithLookup(
	connections map[string]wanstate.ConnectionState,
	now time.Time,
	localMACConns map[string]struct{},
	lookupLocalMAC lookupLocalMACFunc,
) map[string]resolvedConnectionLeases {
	values := leaseValues{
		connections:    connections,
		now:            now,
		lookupLocalMAC: lookupLocalMAC,
	}
	resolved := make(map[string]resolvedConnectionLeases, len(connections)+len(localMACConns))

	for connectionID := range connections {
		entry := resolvedConnectionLeases{
			ipv4:      values.resolveState(ipv4Lease, connectionID),
			ipv6PD:    values.resolveState(ipv6Delegation, connectionID),
			ipv4NHMAC: values.resolveMACState(ipv4NextHopMAC, connectionID),
			ipv6NHMAC: values.resolveMACState(ipv6NextHopMAC, connectionID),
			localMAC:  resolvedMAC{state: LiveValuePending, ambiguous: false, mac: ""},
		}
		if _, wantLocalMAC := localMACConns[connectionID]; wantLocalMAC {
			entry.localMAC = values.resolveLocalMACState(connectionID)
		}

		resolved[connectionID] = entry
	}

	for connectionID := range localMACConns {
		if _, exists := resolved[connectionID]; exists {
			continue
		}

		resolved[connectionID] = resolvedConnectionLeases{
			ipv4: resolvedLease{
				state:     LiveValuePending,
				ambiguous: false,
				prefix:    netip.Prefix{},
			},
			ipv6PD: resolvedLease{
				state:     LiveValuePending,
				ambiguous: false,
				prefix:    netip.Prefix{},
			},
			ipv4NHMAC: resolvedMAC{state: LiveValuePending, ambiguous: false, mac: ""},
			ipv6NHMAC: resolvedMAC{state: LiveValuePending, ambiguous: false, mac: ""},
			localMAC:  values.resolveLocalMACState(connectionID),
		}
	}

	return resolved
}

type unavailableLeaseError struct {
	reference  string
	connection string
	family     string
	state      LiveValueState
	omitReason string
	reason     error
}

func (e unavailableLeaseError) Error() string { return e.reference + ": " + e.reason.Error() }

func (v leaseValues) value(reference string) (string, error) {
	kind, connectionID, ok := strings.Cut(reference, ":")
	if !ok || connectionID == "" {
		return "", errLeaseOperand
	}

	switch leaseKind(kind) {
	case localMAC:
		return v.localMAC(connectionID)
	case ipv4NextHopMAC, ipv6NextHopMAC:
		return v.nextHopMAC(leaseKind(kind), connectionID)
	case ipv4Lease:
		prefix, err := v.assignment(ipv4Lease, connectionID)
		if err != nil {
			return "", err
		}

		return prefix.Addr().String(), nil
	case ipv6Delegation:
		prefix, err := v.assignment(ipv6Delegation, connectionID)
		if err != nil {
			return "", err
		}

		return prefix.String(), nil
	default:
		return "", errLeaseOperand
	}
}

func (v leaseValues) assignment(kind leaseKind, connectionID string) (netip.Prefix, error) {
	reference := string(kind) + ":" + connectionID
	connection := v.connections[connectionID]
	var assignments []interfaceintent.Assignment
	var required interfaceintent.AssignmentKind
	switch kind {
	case ipv4Lease:
		required = interfaceintent.AssignmentDHCPv4
		assignments = connection.IPv4.Assignments
	case ipv6Delegation:
		required = interfaceintent.AssignmentDHCPv6IAPD
		assignments = connection.IPv6.Assignments
	case ipv4NextHopMAC, ipv6NextHopMAC, localMAC:
		return netip.Prefix{}, errLeaseOperand
	default:
		return netip.Prefix{}, errLeaseOperand
	}

	var selected netip.Prefix

	for _, assignment := range assignments {
		if assignment.Kind != required || !assignment.Valid || !assignment.Value.IsValid() {
			continue
		}

		if deadline := assignment.ValidUntil; deadline != nil && !deadline.IsZero() &&
			!v.now.Before(*deadline) {
			continue
		}

		value := assignment.Value.Masked()
		if required == interfaceintent.AssignmentDHCPv4 {
			address := assignment.Value.Addr()
			if !address.Is4() {
				continue
			}

			value = netip.PrefixFrom(address, address.BitLen())
		} else if !value.Addr().Is6() || value.Addr().Is4In6() {
			continue
		}

		if selected.IsValid() && selected != value {
			return netip.Prefix{}, unavailableLeaseError{
				reference:  reference,
				connection: connectionID,
				family:     kind.family(),
				state:      LiveValueWithdrawn,
				omitReason: OmitReasonAmbiguous,
				reason:     errLeaseAmbiguous,
			}
		}

		selected = value
	}

	if !selected.IsValid() {
		return netip.Prefix{}, unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     kind.family(),
			state:      v.classifyMissingLease(kind, connectionID),
			omitReason: kind.missingReason(),
			reason:     errLeaseMissing,
		}
	}

	return selected, nil
}

func forEachMatchString(match *ovsconfig.Match, visit func(string)) {
	if match == nil {
		return
	}

	visit(match.IPv4Src)
	visit(match.IPv4Dst)
	visit(match.IPv6Src)
	visit(match.IPv6Dst)
}

func forEachActionString(actions []ovsconfig.Action, visit func(string)) {
	for index := range actions {
		action := &actions[index]
		visit(action.SetEthSrc)
		visit(action.SetEthDst)
		if action.SetField != nil {
			visit(action.SetField.IPv4Src)
			visit(action.SetField.IPv4Dst)
			visit(action.SetField.IPv6Src)
			visit(action.SetField.IPv6Dst)
		}

		if action.CT != nil {
			if action.CT.NAT != nil {
				visit(action.CT.NAT.Address)
				visit(action.CT.NAT.AddressEnd)
			}

			forEachActionString(action.CT.Exec, visit)
		}

		if action.NAT64 != nil {
			visit(action.NAT64.SourceIPv4)
			visit(action.NAT64.PoolStart)
			visit(action.NAT64.PoolEnd)
		}

		if action.Clone != nil {
			forEachActionString(action.Clone.Actions, visit)
		}
	}
}

func visitMatchPlaceholderStrings(match *ovsconfig.Match, visit func(*string) error) error {
	if match == nil {
		return nil
	}

	for _, ptr := range []*string{
		&match.IPv4Src,
		&match.IPv4Dst,
		&match.IPv6Src,
		&match.IPv6Dst,
	} {
		if err := visit(ptr); err != nil {
			return err
		}
	}

	return nil
}

func visitStringPointers(visit func(*string) error, targets ...*string) error {
	for _, ptr := range targets {
		if err := visit(ptr); err != nil {
			return err
		}
	}

	return nil
}

func visitActionPlaceholderStrings(actions []ovsconfig.Action, visit func(*string) error) error {
	for index := range actions {
		if err := visitSingleActionPlaceholders(&actions[index], visit); err != nil {
			return err
		}
	}

	return nil
}

func visitSingleActionPlaceholders(action *ovsconfig.Action, visit func(*string) error) error {
	if err := visitStringPointers(visit, &action.SetEthSrc, &action.SetEthDst); err != nil {
		return err
	}

	if action.SetField != nil {
		err := visitStringPointers(
			visit,
			&action.SetField.IPv4Src,
			&action.SetField.IPv4Dst,
			&action.SetField.IPv6Src,
			&action.SetField.IPv6Dst,
		)
		if err != nil {
			return err
		}
	}

	if action.CT != nil {
		if err := visitCTPlaceholders(action.CT, visit); err != nil {
			return err
		}
	}

	if action.NAT64 != nil {
		err := visitStringPointers(
			visit,
			&action.NAT64.SourceIPv4,
			&action.NAT64.PoolStart,
			&action.NAT64.PoolEnd,
		)
		if err != nil {
			return err
		}
	}

	if action.Clone != nil {
		return visitActionPlaceholderStrings(action.Clone.Actions, visit)
	}

	return nil
}

func visitCTPlaceholders(conntrack *ovsconfig.CTAction, visit func(*string) error) error {
	if conntrack.NAT != nil {
		err := visitStringPointers(visit, &conntrack.NAT.Address, &conntrack.NAT.AddressEnd)
		if err != nil {
			return err
		}
	}

	return visitActionPlaceholderStrings(conntrack.Exec, visit)
}

func (v leaseValues) bindValue(value string) (string, error) {
	if !strings.Contains(value, "${") && !strings.Contains(value, "}") {
		return value, nil
	}

	ref, ok := strings.CutPrefix(value, "${")
	ref, closed := strings.CutSuffix(ref, "}")
	if !ok || !closed || strings.ContainsAny(ref, "{}") {
		return "", errLeaseOperand
	}

	return v.value(ref)
}

func selectUnavailableError(
	current *unavailableLeaseError,
	candidate unavailableLeaseError,
) *unavailableLeaseError {
	if current == nil {
		copied := candidate

		return &copied
	}

	// Confirmed withdrawal always takes precedence over a pending value in the
	// same rule so expired or NAKed leases remove rules even if a neighbor is
	// also pending.
	if current.state != LiveValueWithdrawn && candidate.state == LiveValueWithdrawn {
		copied := candidate

		return &copied
	}

	return current
}

func (v leaseValues) actions(source []ovsconfig.Action) ([]ovsconfig.Action, error) {
	actions := ovsconfig.CloneActions(source)
	var unavailable *unavailableLeaseError

	err := visitActionPlaceholderStrings(
		actions,
		func(target *string) error {
			bound, bindErr := v.bindValue(*target)
			if bindErr != nil {
				if missing, ok := errors.AsType[unavailableLeaseError](bindErr); ok {
					unavailable = selectUnavailableError(unavailable, missing)

					return nil
				}

				return bindErr
			}

			*target = bound

			return nil
		},
	)
	if err != nil {
		return nil, err
	}

	if unavailable != nil {
		return nil, *unavailable
	}

	return actions, nil
}

func (v leaseValues) bindFlow(flow *ovsconfig.Flow) error {
	flow.Match = flow.Match.Copy()
	var unavailable *unavailableLeaseError

	if err := visitMatchPlaceholderStrings(
		flow.Match,
		func(target *string) error {
			bound, bindErr := v.bindValue(*target)
			if bindErr != nil {
				if missing, ok := errors.AsType[unavailableLeaseError](bindErr); ok {
					unavailable = selectUnavailableError(unavailable, missing)

					return nil
				}

				return bindErr
			}

			*target = bound

			return nil
		},
	); err != nil {
		return err
	}

	actions, err := v.actions(flow.Actions)
	if err != nil {
		if missing, ok := errors.AsType[unavailableLeaseError](err); ok {
			unavailable = selectUnavailableError(unavailable, missing)
		} else {
			return err
		}
	}

	if unavailable != nil {
		return *unavailable
	}

	flow.Actions = actions

	return nil
}

func omittedFromUnavailable(
	rule string,
	err error,
	flowCookie uint64,
	groupID uint32,
	bucketID uint32,
	isBucket bool,
) OmittedRule {
	if missing, ok := errors.AsType[unavailableLeaseError](err); ok {
		return OmittedRule{
			Rule:       rule,
			Connection: missing.connection,
			Family:     missing.family,
			Reason:     missing.omitReason,
			State:      missing.state,
			flowCookie: flowCookie,
			flowTable:  0,
			groupID:    groupID,
			bucketID:   bucketID,
			isBucket:   isBucket,
			isMapping:  false,
		}
	}

	return OmittedRule{
		Rule:       rule,
		Connection: "",
		Family:     "",
		Reason:     err.Error(),
		State:      LiveValuePending,
		flowCookie: flowCookie,
		flowTable:  0,
		groupID:    groupID,
		bucketID:   bucketID,
		isBucket:   isBucket,
		isMapping:  false,
	}
}

func mergeMappingOmission(
	entry OmittedRule,
	connectionID string,
	mappingOmitted map[string]OmittedRule,
	covered map[string]bool,
) OmittedRule {
	if connectionID == "" {
		return entry
	}

	mapOmit, hasMapOmit := mappingOmitted[connectionID]
	if !hasMapOmit {
		return entry
	}

	covered[connectionID] = true
	if entry.State != LiveValueWithdrawn && mapOmit.State == LiveValueWithdrawn {
		entry.State = LiveValueWithdrawn
		entry.Connection = mapOmit.Connection
		entry.Family = mapOmit.Family
		entry.Reason = mapOmit.Reason
	}

	return entry
}

func pendingMappingOmission(
	connectionID string,
	mappingOmitted map[string]OmittedRule,
	covered map[string]bool,
) (OmittedRule, bool) {
	var empty OmittedRule

	if connectionID == "" {
		return empty, false
	}

	mapOmit, hasMapOmit := mappingOmitted[connectionID]
	if !hasMapOmit || mapOmit.State != LiveValuePending {
		return empty, false
	}

	covered[connectionID] = true

	return mapOmit, true
}

func (v leaseValues) bindOpenFlowFlows(
	ctx context.Context,
	configured []ovsconfig.Flow,
	mappingOmitted map[string]OmittedRule,
	covered map[string]bool,
) ([]ovsconfig.Flow, []OmittedRule, error) {
	flows := make([]ovsconfig.Flow, 0, len(configured))
	var omitted []OmittedRule

	for _, flow := range configured {
		err := v.bindFlow(&flow)
		if errors.Is(err, errLeaseOperand) {
			return nil, nil, fmt.Errorf("flow %q: %w", flow.Name, err)
		}

		if err != nil {
			entry := omittedFromUnavailable(flow.Name, err, flow.Cookie(), 0, 0, false)
			entry.flowTable = flow.Table
			entry = mergeMappingOmission(entry, flow.Connection, mappingOmitted, covered)
			omitted = append(omitted, entry)
			slog.WarnContext(
				ctx,
				"Omitting OpenFlow rule",
				"flow",
				flow.Name,
				"state",
				entry.State.String(),
				"err",
				err,
			)

			continue
		}

		if mapOmit, ok := pendingMappingOmission(flow.Connection, mappingOmitted, covered); ok {
			omitted = append(
				omitted,
				OmittedRule{
					Rule:       flow.Name,
					Connection: mapOmit.Connection,
					Family:     mapOmit.Family,
					Reason:     mapOmit.Reason,
					State:      LiveValuePending,
					flowCookie: flow.Cookie(),
					flowTable:  flow.Table,
					groupID:    0,
					bucketID:   0,
					isBucket:   false,
					isMapping:  false,
				},
			)
			slog.WarnContext(
				ctx,
				"Omitting OpenFlow rule with pending delegated prefix",
				"flow",
				flow.Name,
				"connection",
				flow.Connection,
			)

			continue
		}

		flows = append(flows, flow)
	}

	return flows, omitted, nil
}

func (v leaseValues) bindOpenFlowGroups(
	ctx context.Context,
	configured []ovsconfig.Group,
	configuredMappings map[string]config.NPTv6Translation,
	mappingOmitted map[string]OmittedRule,
	covered map[string]bool,
) ([]ovsconfig.Group, []OmittedRule, error) {
	groups := slices.Clone(configured)
	var omitted []OmittedRule

	for index, group := range groups {
		buckets, groupOmitted, err := v.bindGroupBuckets(
			ctx,
			group,
			configuredMappings,
			mappingOmitted,
			covered,
		)
		if err != nil {
			return nil, nil, err
		}

		groups[index].Buckets = buckets
		omitted = append(omitted, groupOmitted...)
	}

	return groups, omitted, nil
}

func (v leaseValues) bindGroupBuckets(
	ctx context.Context,
	group ovsconfig.Group,
	configuredMappings map[string]config.NPTv6Translation,
	mappingOmitted map[string]OmittedRule,
	covered map[string]bool,
) ([]ovsconfig.Bucket, []OmittedRule, error) {
	buckets := make([]ovsconfig.Bucket, 0, len(group.Buckets))
	var omitted []OmittedRule

	for _, bucket := range group.Buckets {
		if group.Type == ovsconfig.GroupIndirect &&
			(hasLeasePlaceholder(bucket.Actions) ||
				isDelegatedConnection(bucket.Connection, configuredMappings)) {
			return nil, nil, fmt.Errorf(
				"group %d bucket %d: %w",
				group.ID,
				bucket.ID,
				errIndirectLeaseBucket,
			)
		}

		boundActions, err := v.actions(bucket.Actions)
		if errors.Is(err, errLeaseOperand) {
			return nil, nil, fmt.Errorf("group %d bucket %d: %w", group.ID, bucket.ID, err)
		}

		if err != nil {
			ruleLabel := fmt.Sprintf("group %d bucket %d", group.ID, bucket.ID)
			entry := omittedFromUnavailable(ruleLabel, err, 0, group.ID, bucket.ID, true)
			entry = mergeMappingOmission(entry, bucket.Connection, mappingOmitted, covered)
			omitted = append(omitted, entry)
			slog.WarnContext(
				ctx,
				"Omitting OpenFlow bucket",
				"group",
				group.ID,
				"bucket",
				bucket.ID,
				"state",
				entry.State.String(),
				"err",
				err,
			)

			continue
		}

		if mapOmit, ok := pendingMappingOmission(bucket.Connection, mappingOmitted, covered); ok {
			omitted = append(
				omitted,
				OmittedRule{
					Rule:       fmt.Sprintf("group %d bucket %d", group.ID, bucket.ID),
					Connection: mapOmit.Connection,
					Family:     mapOmit.Family,
					Reason:     mapOmit.Reason,
					State:      LiveValuePending,
					flowCookie: 0,
					flowTable:  0,
					groupID:    group.ID,
					bucketID:   bucket.ID,
					isBucket:   true,
					isMapping:  false,
				},
			)
			slog.WarnContext(
				ctx,
				"Omitting OpenFlow bucket with pending delegated prefix",
				"group",
				group.ID,
				"bucket",
				bucket.ID,
				"connection",
				bucket.Connection,
			)

			continue
		}

		bucket.Actions = boundActions
		buckets = append(buckets, bucket)
	}

	return buckets, omitted, nil
}

func (v leaseValues) openFlow(
	ctx context.Context,
	cfg ovsconfig.OpenFlowConfig,
) (ovsconfig.OpenFlowConfig, []OmittedRule, error) {
	configuredMappings := cfg.Mappings
	resolvedMappings, mappingOmitted := v.resolveMappings(ctx, configuredMappings)
	cfg.Mappings = resolvedMappings
	coveredMapping := make(map[string]bool)

	flows, flowOmitted, err := v.bindOpenFlowFlows(ctx, cfg.Flows, mappingOmitted, coveredMapping)
	if err != nil {
		return cfg, nil, err
	}

	cfg.Flows = flows

	groups, groupOmitted, err := v.bindOpenFlowGroups(
		ctx,
		cfg.Groups,
		configuredMappings,
		mappingOmitted,
		coveredMapping,
	)
	if err != nil {
		return cfg, nil, err
	}

	cfg.Groups = groups

	omitted := make([]OmittedRule, 0, len(flowOmitted)+len(groupOmitted)+len(mappingOmitted))
	omitted = append(omitted, flowOmitted...)
	omitted = append(omitted, groupOmitted...)

	for connectionID, mapOmit := range mappingOmitted {
		if !coveredMapping[connectionID] {
			omitted = append(omitted, mapOmit)
		}
	}

	return cfg, omitted, nil
}

func hasLeasePlaceholder(actions []ovsconfig.Action) bool {
	found := false
	forEachActionString(
		actions,
		func(value string) {
			if strings.Contains(value, "${") || strings.Contains(value, "}") {
				found = true
			}
		},
	)

	return found
}

func isDelegatedConnection(
	connectionID string,
	mappings map[string]config.NPTv6Translation,
) bool {
	if connectionID == "" {
		return false
	}

	mapping, ok := mappings[connectionID]

	return ok && mapping.ExternalSource == config.PrefixDelegated
}
