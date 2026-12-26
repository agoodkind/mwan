package networkjson

// This builder combines OVS bridge and OpenFlow settings with the WAN
// connections that supply BGP sessions, probe verdicts, and prefix mappings.
// A conditional rule can depend on a probe for a different WAN connection.
//
// Example:
//
//	action "mod_dl_dst" with "${ipv4-next-hop-mac:isp}" -> validated against WAN "isp" IPv4

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
)

const (
	ovsLeaseKindDHCPv4         = "dhcpv4"
	ovsLeaseKindDHCPv6PD       = "dhcpv6-pd"
	ovsLeaseKindIPv4NextHopMAC = "ipv4-next-hop-mac"
	ovsLeaseKindIPv6NextHopMAC = "ipv6-next-hop-mac"
	trapPortsPerEntry          = 2
)

var (
	errOVSStartupTimeout    = errors.New("ovs/startup-timeout-millis must be at least 1")
	errOVSStatusPoll        = errors.New("ovs/status-poll-millis must be at least 1")
	errOVSPortRetryMax      = errors.New("ovs/port-retry-max-millis must be at least 1")
	errOpenFlowTimeout      = errors.New("openflow/update-timeout-millis must be at least 1")
	errOpenFlowReconnectMax = errors.New("openflow/reconnect-max-millis must be at least 1")
	errUnknownOVSWAN        = errors.New("unknown WAN connection")
	errMissingOVSNPTv6      = errors.New(
		"OpenFlow connection requires an NPTv6 translation mapping",
	)
	errInvalidOVSLeaseOperand = errors.New(
		"expected ${dhcpv4:connection-id}, ${dhcpv6-pd:connection-id}, " +
			"${ipv4-next-hop-mac:connection-id}, or ${ipv6-next-hop-mac:connection-id}",
	)
	errUnknownOVSLeaseKind = errors.New("unknown runtime placeholder kind")
	errOVSLeaseNotEnabled  = errors.New(
		"WAN connection does not support requested placeholder kind",
	)
	errConditionProbe  = errors.New("health condition requires an enabled WAN health probe")
	errConditionChoice = errors.New(
		"select exactly one healthy-connection or unhealthy-connection",
	)
	errConditionFamily       = errors.New("health condition family must be ipv4, ipv6, or any")
	errConditionFamilyTarget = errors.New(
		"health condition family requires a health target for that family",
	)
	errIndirectCondition = errors.New(
		"an indirect group requires an unconditional bucket. Apply health conditions to referring flows",
	)
	errIndirectLeaseAction = errors.New(
		"an indirect group bucket cannot reference runtime placeholders. " +
			"Put runtime-dependent actions on referring flows",
	)
	errOVSBackupExport = errors.New(
		"BGP backup-for requires kernel ISP forwarding readiness",
	)
	errMissingOVSProbeTimeout = errors.New(
		"steering-group/health/probe-timeout is required for enabled health probes",
	)
	errOVSAddressMapping = errors.New(
		"the OVS dataplane does not support ipv6/translation/nptv6/address-mapping",
	)
	errOVSSteeringPolicy = errors.New(
		"the OVS dataplane does not support steering-group/policy",
	)
	errNonSelectWeight = errors.New(
		"bucket weight is valid only for select OpenFlow groups",
	)
	errFastFailoverWatch = errors.New(
		"a fast-failover OpenFlow group bucket requires watch-port or watch-group",
	)
	errNonFastFailoverWatch = errors.New(
		"bucket watch-port and watch-group are valid only for fast-failover and select OpenFlow groups",
	)
	errUnknownWatchPort  = errors.New("watch-port must match a configured OVS port or LOCAL")
	errUnknownWatchGroup = errors.New(
		"watch-group must match another configured OpenFlow group ID",
	)
	errPacketTrapRateLimit = errors.New("ovs/packet-trap/rate-limit-pps must be at least 1")
	errPacketTrapNoPorts   = errors.New(
		"ovs/packet-trap requires at least one connection port pair",
	)
	errPacketTrapSamePort = errors.New(
		"ovs/packet-trap egress-port and ingress-port must differ",
	)
	errPacketTrapUnknownPort   = errors.New("ovs/packet-trap port must match a configured OVS port")
	errPacketTrapDuplicatePort = errors.New(
		"ovs/packet-trap port name is used by more than one trap",
	)
	errPacketTrapDuplicateConn = errors.New("ovs/packet-trap connection is duplicated")
)

type ovsWire struct {
	ovsconfig.Config

	TimeoutMillis      *uint32       `json:"startup-timeout-millis"`
	StatusPollMillis   *uint32       `json:"status-poll-millis"`
	PortRetryMaxMillis *uint32       `json:"port-retry-max-millis"`
	OpenFlow           *openFlowWire `json:"openflow"`
}

type openFlowWire struct {
	ovsconfig.OpenFlowConfig

	UpdateTimeoutMillis *uint32 `json:"update-timeout-millis"`
	ReconnectMaxMillis  *uint32 `json:"reconnect-max-millis"`
}

func (wire *ovsWire) config() *ovsconfig.Config {
	cfg := wire.Config
	cfg.TimeoutMillis = defaultMillis(wire.TimeoutMillis, ovsconfig.DefaultStartupTimeoutMillis)
	cfg.StatusPollMillis = defaultMillis(wire.StatusPollMillis, ovsconfig.DefaultStatusPollMillis)
	cfg.PortRetryMaxMillis = defaultMillis(
		wire.PortRetryMaxMillis,
		ovsconfig.DefaultPortRetryMaxMillis,
	)
	if wire.OpenFlow != nil {
		cfg.OpenFlow = wire.OpenFlow.config()
	}

	return &cfg
}

func (wire *openFlowWire) config() *ovsconfig.OpenFlowConfig {
	cfg := wire.OpenFlowConfig
	cfg.UpdateTimeoutMillis = defaultMillis(
		wire.UpdateTimeoutMillis,
		ovsconfig.DefaultUpdateTimeoutMillis,
	)
	cfg.ReconnectMaxMillis = defaultMillis(
		wire.ReconnectMaxMillis,
		ovsconfig.DefaultReconnectMaxMillis,
	)

	return &cfg
}

func defaultMillis(value *uint32, fallback uint32) uint32 {
	if value == nil {
		return fallback
	}

	return *value
}

func buildOVSHost(doc *document, loaded *Config) (*Config, error) {
	if len(loaded.Rejected) != 0 {
		return nil, loaded.Rejected[0].Err
	}

	if err := validateActiveDependencies(loaded.Connections); err != nil {
		return nil, err
	}

	group := doc.Interfaces.SteeringGroup
	if len(group.Policies) != 0 {
		return nil, fmt.Errorf(
			"steering policy %q: %w",
			group.Policies[0].Name,
			errOVSSteeringPolicy,
		)
	}

	if group.Health.ProbeTimeout != nil {
		loaded.ProbeTimeoutMillis = *group.Health.ProbeTimeout
	}

	var providerIDs []string

	for _, entry := range doc.Interfaces.Interface {
		if hasAddressMappings(entry) {
			return nil, fmt.Errorf("interface %q: %w", entry.Name, errOVSAddressMapping)
		}

		if entry.WAN == nil {
			continue
		}

		connectionID := loaded.ConnectionIDs[entry.Name].String()
		label := "wan " + entry.WAN.Name
		sessions, err := buildBGPSessions(label, entry)
		if err != nil {
			return nil, err
		}

		if err := loadOVSMapping(loaded.OVS.OpenFlow, connectionID, entry); err != nil {
			return nil, err
		}

		var provider config.DaemonWANEntry

		for _, session := range sessions {
			if len(session.BackupFor) != 0 {
				slog.Error(
					"OVS gateway rejected a BGP backup export",
					"session",
					session.Session.Name,
					"err",
					errOVSBackupExport,
				)

				return nil, fmt.Errorf(
					"%s session %s: %w",
					label,
					session.Session.Name,
					errOVSBackupExport,
				)
			}
		}

		provider.ProviderName = entry.WAN.Name
		provider.Iface = entry.Name
		provider.BGPSessions = sessions
		loaded.WAN[connectionID] = provider
		providerIDs = append(providerIDs, connectionID)
		if entry.WAN.Health == nil {
			continue
		}

		probe, err := buildHealth(label, entry.WAN.Health)
		if err != nil {
			return nil, err
		}

		if probe.Enabled && loaded.ProbeTimeoutMillis == 0 {
			return nil, errMissingOVSProbeTimeout
		}

		loaded.Health[connectionID] = *probe
	}

	if err := prepareOVSRules(loaded); err != nil {
		return nil, err
	}

	if err := checkBGPSessionSet(loaded, providerIDs); err != nil {
		return nil, err
	}

	return finishNetwork(doc, loaded, nil)
}

func loadOVSMapping(
	settings *ovsconfig.OpenFlowConfig,
	connectionID string,
	entry ifaceEntry,
) error {
	if settings == nil || entry.IPv6 == nil || entry.IPv6.Translation == nil ||
		entry.IPv6.Translation.Mode != config.TranslationNPTv6 {
		return nil
	}

	wire := entry.IPv6.Translation.NPT
	if wire != nil && wire.ExternalSource == "" && wire.ExternalPrefix != "" {
		wire.ExternalSource = config.PrefixConfigured
	}

	policy, err := buildTranslationV6("wan "+connectionID, entry)
	if err != nil {
		return err
	}

	if settings.Mappings == nil {
		settings.Mappings = make(map[string]config.NPTv6Translation)
	}

	settings.Mappings[connectionID] = *policy.NPT

	return nil
}

func checkOVSConnection(loaded *Config, connectionID string, condition *ovsconfig.Condition) error {
	if connectionID != "" {
		if _, ok := loaded.WAN[connectionID]; !ok {
			slog.Error(
				"OpenFlow entry uses an unknown WAN connection",
				"connection",
				connectionID,
				"err",
				errUnknownOVSWAN,
			)

			return fmt.Errorf("%w %q", errUnknownOVSWAN, connectionID)
		}

		if loaded.OVS == nil || loaded.OVS.OpenFlow == nil {
			return fmt.Errorf("%w %q", errMissingOVSNPTv6, connectionID)
		}

		if _, hasMapping := loaded.OVS.OpenFlow.Mappings[connectionID]; !hasMapping {
			slog.Error(
				"OpenFlow entry connection lacks an NPTv6 mapping",
				"connection",
				connectionID,
				"err",
				errMissingOVSNPTv6,
			)

			return fmt.Errorf("%w %q", errMissingOVSNPTv6, connectionID)
		}
	}

	return checkOVSCondition(loaded, condition)
}

func prepareOVSRules(loaded *Config) error {
	if loaded.OVS.TimeoutMillis == 0 {
		return errOVSStartupTimeout
	}

	if loaded.OVS.StatusPollMillis == 0 {
		return errOVSStatusPoll
	}

	if loaded.OVS.PortRetryMaxMillis == 0 {
		return errOVSPortRetryMax
	}

	for _, port := range loaded.OVS.Ports {
		if port.BFD == nil {
			continue
		}

		if err := checkOVSProbe(loaded, port.BFD.Connection); err != nil {
			return fmt.Errorf("OVS port %q BFD: %w", port.Name, err)
		}
	}

	if err := validateOVSMetrics(loaded.OVS); err != nil {
		return err
	}

	settings := loaded.OVS.OpenFlow
	if settings == nil {
		return nil
	}

	if settings.UpdateTimeoutMillis == 0 {
		return errOpenFlowTimeout
	}

	if settings.ReconnectMaxMillis == 0 {
		return errOpenFlowReconnectMax
	}

	if _, err := ovsconfig.RuleCookies(settings.Flows); err != nil {
		slog.Error("OVS OpenFlow rule cookies collide", "err", err)

		return fmt.Errorf("validate OpenFlow rule cookies: %w", err)
	}

	connectionsByID := make(map[string]interfaceintent.Connection, len(loaded.Connections))
	for _, connection := range loaded.Connections {
		connectionsByID[connection.ID.String()] = connection
	}

	ports := make(map[string]bool, len(loaded.OVS.Ports))
	for _, port := range loaded.OVS.Ports {
		ports[port.Name] = true
	}

	if err := validateOVSPacketTrap(loaded, ports); err != nil {
		return err
	}

	if err := prepareOVSFlows(loaded, connectionsByID, ports, settings.Flows); err != nil {
		return err
	}

	return prepareOVSGroups(loaded, connectionsByID, ports, settings.Groups)
}

func prepareOVSFlows(
	loaded *Config,
	connectionsByID map[string]interfaceintent.Connection,
	ports map[string]bool,
	flows []ovsconfig.Flow,
) error {
	for _, flow := range flows {
		if err := validateForEachRoute(flow.ForEachRoute); err != nil {
			slog.Error("Invalid OpenFlow flow for-each-route", "flow", flow.Name, "err", err)

			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if err := checkOVSConnection(loaded, flow.Connection, flow.Condition); err != nil {
			slog.Error("Invalid OpenFlow flow connection", "flow", flow.Name, "err", err)

			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if err := loaded.resolveFrameSizes(flow.Actions); err != nil {
			slog.Error("Invalid OpenFlow flow frame size", "flow", flow.Name, "err", err)

			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if err := validateOVSMatch(
			loaded,
			connectionsByID,
			flow.Match,
			flow.ForEachRoute,
		); err != nil {
			slog.Error("Invalid OpenFlow flow match", "flow", flow.Name, "err", err)

			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if flow.Match != nil {
			if err := validateOVSPortName(ports, flow.Match.InPort); err != nil {
				return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
			}
		}

		if err := validateOVSActions(
			loaded,
			connectionsByID,
			flow.Actions,
			false,
			flow.ForEachRoute,
		); err != nil {
			slog.Error("Invalid OpenFlow flow action", "flow", flow.Name, "err", err)

			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if err := validateOVSActionPorts(ports, flow.Actions); err != nil {
			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if err := validateOVSMatchPrerequisites(flow.Match); err != nil {
			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}

		if err := validateOVSFlowActionPrerequisites(
			flow.Match,
			flow.Actions,
			flow.ForEachRoute,
		); err != nil {
			return fmt.Errorf("OpenFlow flow %q: %w", flow.Name, err)
		}
	}

	return validateOVSFlowDuplicates(flows)
}

func prepareOVSGroups(
	loaded *Config,
	connectionsByID map[string]interfaceintent.Connection,
	ports map[string]bool,
	groups []ovsconfig.Group,
) error {
	groupIDs := make(map[uint32]bool, len(groups))
	for _, group := range groups {
		groupIDs[group.ID] = true
	}

	for _, group := range groups {
		for _, bucket := range group.Buckets {
			if err := validateOVSGroupBucket(loaded, group, bucket, ports, groupIDs); err != nil {
				slog.Error(
					"Invalid OpenFlow group bucket",
					"group",
					group.ID,
					"bucket",
					bucket.ID,
					"err",
					err,
				)

				return fmt.Errorf("OpenFlow group %d bucket %d: %w", group.ID, bucket.ID, err)
			}

			if err := loaded.resolveFrameSizes(bucket.Actions); err != nil {
				return fmt.Errorf("OpenFlow group %d bucket %d: %w", group.ID, bucket.ID, err)
			}

			if err := validateOVSActions(
				loaded,
				connectionsByID,
				bucket.Actions,
				false,
				nil,
			); err != nil {
				return fmt.Errorf("OpenFlow group %d bucket %d: %w", group.ID, bucket.ID, err)
			}

			if err := validateOVSActionPorts(ports, bucket.Actions); err != nil {
				return fmt.Errorf("OpenFlow group %d bucket %d: %w", group.ID, bucket.ID, err)
			}
		}
	}

	return nil
}

func validateOVSLeasePlaceholder(
	loaded *Config,
	connections map[string]interfaceintent.Connection,
	reference string,
) error {
	kind, connectionID, ok := strings.Cut(reference, ":")
	if !ok || kind == "" || connectionID == "" {
		return errInvalidOVSLeaseOperand
	}

	switch kind {
	case ovsLeaseKindDHCPv4,
		ovsLeaseKindDHCPv6PD,
		ovsLeaseKindIPv4NextHopMAC,
		ovsLeaseKindIPv6NextHopMAC:
	default:
		slog.Error(
			"Unknown OpenFlow runtime placeholder kind",
			"kind",
			kind,
			"err",
			errUnknownOVSLeaseKind,
		)

		return fmt.Errorf("%w %q", errUnknownOVSLeaseKind, kind)
	}

	if _, isWAN := loaded.WAN[connectionID]; !isWAN {
		slog.Error(
			"Unknown OpenFlow lease placeholder WAN",
			"connection_id",
			connectionID,
			"err",
			errUnknownOVSWAN,
		)

		return fmt.Errorf("%w %q", errUnknownOVSWAN, connectionID)
	}

	connection, found := connections[connectionID]
	if !found {
		slog.Error(
			"Missing OpenFlow lease placeholder connection",
			"connection_id",
			connectionID,
			"err",
			errUnknownOVSWAN,
		)

		return fmt.Errorf("%w %q", errUnknownOVSWAN, connectionID)
	}

	if !connectionUsesLeaseKind(connection, kind) {
		slog.Error(
			"OpenFlow lease placeholder references disabled DHCP kind",
			"connection_id",
			connectionID,
			"kind",
			kind,
			"err",
			errOVSLeaseNotEnabled,
		)

		return fmt.Errorf("%w: %q does not use %s", errOVSLeaseNotEnabled, connectionID, kind)
	}

	return nil
}

func connectionUsesLeaseKind(connection interfaceintent.Connection, kind string) bool {
	switch kind {
	case ovsLeaseKindDHCPv4:
		return connection.IPv4 != nil && connection.IPv4.DHCP != nil && *connection.IPv4.DHCP
	case ovsLeaseKindDHCPv6PD:
		if connection.IPv6 == nil || connection.IPv6.DHCP == nil || !*connection.IPv6.DHCP {
			return false
		}

		requestPrefix := connection.IPv6.Delegation != nil
		if connection.IPv6.DHCPv6 != nil && connection.IPv6.DHCPv6.RequestPrefix != nil {
			requestPrefix = *connection.IPv6.DHCPv6.RequestPrefix
		}

		return requestPrefix
	case ovsLeaseKindIPv4NextHopMAC:
		return connection.IPv4 != nil &&
			(connection.IPv4.Enabled == nil || *connection.IPv4.Enabled)
	case ovsLeaseKindIPv6NextHopMAC:
		return connection.IPv6 != nil &&
			(connection.IPv6.Enabled == nil || *connection.IPv6.Enabled)
	default:
		return false
	}
}

func validateOVSGroupBucket(
	loaded *Config,
	group ovsconfig.Group,
	bucket ovsconfig.Bucket,
	ports map[string]bool,
	groupIDs map[uint32]bool,
) error {
	if bucket.Weight != nil && group.Type != ovsconfig.GroupSelect {
		return errNonSelectWeight
	}

	hasWatch := bucket.WatchPort != "" || bucket.WatchGroup != nil
	if group.Type == ovsconfig.GroupFastFailover && !hasWatch {
		return errFastFailoverWatch
	}

	if hasWatch && group.Type != ovsconfig.GroupFastFailover &&
		group.Type != ovsconfig.GroupSelect {
		return errNonFastFailoverWatch
	}

	if bucket.WatchPort != "" && bucket.WatchPort != "LOCAL" && !ports[bucket.WatchPort] {
		return fmt.Errorf("%w: %q", errUnknownWatchPort, bucket.WatchPort)
	}

	if bucket.WatchGroup != nil &&
		(*bucket.WatchGroup == group.ID || !groupIDs[*bucket.WatchGroup]) {
		return fmt.Errorf("%w: %d", errUnknownWatchGroup, *bucket.WatchGroup)
	}

	if group.Type == ovsconfig.GroupIndirect && bucket.Condition != nil {
		slog.Error(
			"Invalid OpenFlow bucket condition",
			"group",
			group.ID,
			"bucket",
			bucket.ID,
			"err",
			errIndirectCondition,
		)

		return errIndirectCondition
	}

	if err := checkOVSConnection(loaded, bucket.Connection, bucket.Condition); err != nil {
		return err
	}

	if group.Type == ovsconfig.GroupIndirect && slices.ContainsFunc(
		bucket.Actions,
		actionUsesRuntimePlaceholder,
	) {
		slog.Error(
			"Invalid OpenFlow bucket action",
			"group",
			group.ID,
			"bucket",
			bucket.ID,
			"err",
			errIndirectLeaseAction,
		)

		return errIndirectLeaseAction
	}

	return nil
}

func checkOVSCondition(loaded *Config, condition *ovsconfig.Condition) error {
	if condition == nil {
		return nil
	}

	if (condition.HealthyConnection == "") == (condition.UnhealthyConnection == "") {
		return errConditionChoice
	}

	switch condition.Family {
	case ovsconfig.ConditionFamilyIPv4,
		ovsconfig.ConditionFamilyIPv6,
		ovsconfig.ConditionFamilyAny:
	default:
		slog.Error(
			"OVS health condition has invalid family",
			"family",
			condition.Family,
			"err",
			errConditionFamily,
		)

		return fmt.Errorf("%w: %q", errConditionFamily, condition.Family)
	}

	connectionID := condition.ConnectionID()
	if err := checkOVSProbe(loaded, connectionID); err != nil {
		return err
	}

	return checkOVSConditionFamilyTargets(
		loaded.Health[connectionID],
		connectionID,
		condition.Family,
	)
}

func checkOVSConditionFamilyTargets(
	probe config.DaemonHealthWANSection,
	connectionID string,
	family string,
) error {
	switch family {
	case ovsconfig.ConditionFamilyIPv4:
		if !hasHealthTargets(probe.TargetsV4) {
			slog.Error(
				"OVS IPv4 health condition references connection without IPv4 health targets",
				"connection_id",
				connectionID,
				"err",
				errConditionFamilyTarget,
			)

			return fmt.Errorf(
				"%w: %q has no ipv4 health target",
				errConditionFamilyTarget,
				connectionID,
			)
		}
	case ovsconfig.ConditionFamilyIPv6:
		if !hasHealthTargets(probe.TargetsV6) {
			slog.Error(
				"OVS IPv6 health condition references connection without IPv6 health targets",
				"connection_id",
				connectionID,
				"err",
				errConditionFamilyTarget,
			)

			return fmt.Errorf(
				"%w: %q has no ipv6 health target",
				errConditionFamilyTarget,
				connectionID,
			)
		}
	case ovsconfig.ConditionFamilyAny:
		if !hasHealthTargets(probe.TargetsV4) && !hasHealthTargets(probe.TargetsV6) {
			slog.Error(
				"OVS health condition references connection without any health targets",
				"connection_id",
				connectionID,
				"err",
				errConditionFamilyTarget,
			)

			return fmt.Errorf("%w: %q has no health target", errConditionFamilyTarget, connectionID)
		}
	}

	return nil
}

func hasHealthTargets(targets []string) bool {
	return targets == nil || len(targets) > 0
}

func checkOVSProbe(loaded *Config, connectionID string) error {
	if !loaded.Health[connectionID].Enabled {
		slog.Error(
			"OVS requires a WAN probe",
			"connection_id",
			connectionID,
			"err",
			errConditionProbe,
		)

		return fmt.Errorf("%w: %q", errConditionProbe, connectionID)
	}

	return nil
}

func hasAddressMappings(entry ifaceEntry) bool {
	if entry.IPv6 == nil || entry.IPv6.Translation == nil || entry.IPv6.Translation.NPT == nil {
		return false
	}

	return len(entry.IPv6.Translation.NPT.AddressMappings) != 0
}

func validateOVSPacketTrap(loaded *Config, ports map[string]bool) error {
	trapCfg := loaded.OVS.PacketTrap
	if trapCfg == nil {
		return nil
	}

	if trapCfg.RateLimitPPS == 0 {
		return errPacketTrapRateLimit
	}

	if len(trapCfg.Ports) == 0 {
		return errPacketTrapNoPorts
	}

	seenConns := make(map[string]bool, len(trapCfg.Ports))
	seenPorts := make(map[string]bool, len(trapCfg.Ports)*trapPortsPerEntry)

	for _, entry := range trapCfg.Ports {
		if seenConns[entry.Connection] {
			slog.Error(
				"Duplicate OVS packet-trap connection",
				"connection",
				entry.Connection,
				"err",
				errPacketTrapDuplicateConn,
			)

			return fmt.Errorf("%w: %q", errPacketTrapDuplicateConn, entry.Connection)
		}

		seenConns[entry.Connection] = true
		if err := checkOVSConnection(loaded, entry.Connection, nil); err != nil {
			slog.Error(
				"Invalid OVS packet-trap connection",
				"connection",
				entry.Connection,
				"err",
				err,
			)

			return fmt.Errorf("OVS packet-trap connection %q: %w", entry.Connection, err)
		}

		if entry.EgressPort == entry.IngressPort {
			slog.Error(
				"OVS packet-trap ports must differ",
				"port",
				entry.EgressPort,
				"err",
				errPacketTrapSamePort,
			)

			return fmt.Errorf("%w: %q", errPacketTrapSamePort, entry.EgressPort)
		}

		for _, portName := range []string{entry.EgressPort, entry.IngressPort} {
			if !ports[portName] {
				slog.Error(
					"Unknown OVS packet-trap port",
					"port",
					portName,
					"err",
					errPacketTrapUnknownPort,
				)

				return fmt.Errorf("%w: %q", errPacketTrapUnknownPort, portName)
			}

			if seenPorts[portName] {
				slog.Error(
					"Duplicate OVS packet-trap port",
					"port",
					portName,
					"err",
					errPacketTrapDuplicatePort,
				)

				return fmt.Errorf("%w: %q", errPacketTrapDuplicatePort, portName)
			}

			seenPorts[portName] = true
		}
	}

	return nil
}
