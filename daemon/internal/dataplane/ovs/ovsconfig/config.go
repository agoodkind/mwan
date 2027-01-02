// Package ovsconfig models the Open vSwitch settings in WANCONFIG.
// OVSDB settings define the bridge and its ports. OpenFlow settings define
// packet matches, actions, and group buckets within that bridge.
package ovsconfig

import (
	"slices"

	"goodkind.io/mwan/daemon/internal/bfd"
	"goodkind.io/mwan/daemon/internal/config"
)

// Schema defaults and bounds for OVS timing and metrics fields.
const (
	DefaultStartupTimeoutMillis = 10000
	DefaultStatusPollMillis     = 50
	DefaultPortRetryMaxMillis   = 300000
	DefaultUpdateTimeoutMillis  = 10000
	DefaultReconnectMaxMillis   = 1000
	MinMetricsIntervalMillis    = 100
	MaxNATPortLimit             = 65535
	MaxPercentThreshold         = 100
	MaxInterfaceNameLength      = 15

	// RouteFamilyIPv4 selects learned IPv4 internal BGP routes for for-each-route.
	RouteFamilyIPv4 = "ipv4"
	// RouteFamilyIPv6 selects learned IPv6 internal BGP routes for for-each-route.
	RouteFamilyIPv6 = "ipv6"

	// ConditionFamilyIPv4 evaluates the WAN connection's IPv4 health verdict.
	ConditionFamilyIPv4 = "ipv4"
	// ConditionFamilyIPv6 evaluates the WAN connection's IPv6 health verdict.
	ConditionFamilyIPv6 = "ipv6"
	// ConditionFamilyAny evaluates the WAN connection's combined health verdict.
	ConditionFamilyAny = "any"

	// PlaceholderRoutePrefix expands to the learned route CIDR prefix.
	PlaceholderRoutePrefix = "${route-prefix}"
	// PlaceholderRouteAddr expands to the learned host route IP address.
	PlaceholderRouteAddr = "${route-addr}"
	// PlaceholderRouteNextHopMAC expands to the route next-hop MAC.
	PlaceholderRouteNextHopMAC = "${route-next-hop-mac}"
)

// Config specifies a local database, bridge, ports, rules, and optional
// card and switch metrics settings.
type Config struct {
	Socket             string            `json:"database-socket"`
	TimeoutMillis      uint32            `json:"startup-timeout-millis"`
	StatusPollMillis   uint32            `json:"status-poll-millis"`
	PortRetryMaxMillis uint32            `json:"port-retry-max-millis"`
	Bridge             string            `json:"bridge"`
	DatapathType       string            `json:"datapath-type"`
	Offload            string            `json:"offload"`
	Ports              []Port            `json:"port"`
	PacketTrap         *PacketTrapConfig `json:"packet-trap,omitempty"`
	OpenFlow           *OpenFlowConfig   `json:"openflow"`
	Metrics            *MetricsConfig    `json:"metrics,omitempty"`
}

// PacketTrapConfig configures OVS exception-path packet traps that divert
// declared traffic classes to Linux eBPF handlers and return translated
// packets to OpenFlow for egress forwarding.
type PacketTrapConfig struct {
	RateLimitPPS uint32           `json:"rate-limit-pps"`
	Ports        []PacketTrapPort `json:"port"`
}

// PacketTrapPort pairs a WAN connection with the two OVS ports of its Linux
// trap veth pair. The eBPF handler attaches to EgressPort.
type PacketTrapPort struct {
	Connection  string `json:"connection"`
	EgressPort  string `json:"egress-port"`
	IngressPort string `json:"ingress-port"`
}

// Clone returns a deep copy of p so reconciliation snapshots can mutate slices
// without affecting shared configuration state.
//
// Example:
//
//	Input:  PacketTrapConfig with RateLimitPPS 1000 and one connection port pair
//	Output: independent PacketTrapConfig copy with cloned Ports slice
func (p *PacketTrapConfig) Clone() *PacketTrapConfig {
	if p == nil {
		return nil
	}

	return &PacketTrapConfig{
		RateLimitPPS: p.RateLimitPPS,
		Ports:        slices.Clone(p.Ports),
	}
}

// MetricsConfig controls card, switch, and offload counter sampling and
// alert evaluation on an OVS gateway.
type MetricsConfig struct {
	IntervalMillis        uint32               `json:"interval-millis"`
	DPDKTelemetrySocket   string               `json:"dpdk-telemetry-socket,omitempty"`
	DOCATelemetryEndpoint string               `json:"doca-telemetry-endpoint,omitempty"`
	HwmonTempPath         string               `json:"hwmon-temp-path,omitempty"`
	LocalInterfaces       []string             `json:"local-interfaces,omitempty"`
	ConntrackLimit        *uint32              `json:"conntrack-limit,omitempty"`
	NATPortLimit          *uint32              `json:"nat-port-limit,omitempty"`
	Alerts                *MetricsAlertsConfig `json:"alerts,omitempty"`
}

// MetricsAlertsConfig defines operator-configured alert thresholds for
// software fallback, card drops, and connection tracking capacity.
type MetricsAlertsConfig struct {
	SoftwareFallbackPPS          *uint32 `json:"software-fallback-pps,omitempty"`
	SoftwareFallbackPercent      *uint8  `json:"software-fallback-percent,omitempty"`
	CardDropsPerInterval         *uint32 `json:"card-drops-per-interval,omitempty"`
	ConntrackUtilizationPercent  *uint8  `json:"conntrack-utilization-percent,omitempty"`
	ConntrackIPv6DestinationsMax *uint32 `json:"conntrack-ipv6-destinations-max,omitempty"`
}

// Clone returns a deep copy of m so callers can mutate slices or pointers
// without modifying shared configuration snapshots.
//
// OVS reconciliation copies configuration before passing snapshots to worker
// goroutines. A nil receiver returns nil.
//
// Example:
//
//	Input:  MetricsConfig with IntervalMillis 1000 and two local interfaces
//	Output: independent MetricsConfig copy with cloned slices and pointers
func (m *MetricsConfig) Clone() *MetricsConfig {
	if m == nil {
		return nil
	}

	copied := *m
	copied.LocalInterfaces = slices.Clone(m.LocalInterfaces)
	copied.ConntrackLimit = cloneUint32Ptr(m.ConntrackLimit)
	copied.NATPortLimit = cloneUint32Ptr(m.NATPortLimit)
	if m.Alerts != nil {
		copied.Alerts = &MetricsAlertsConfig{
			SoftwareFallbackPPS:          cloneUint32Ptr(m.Alerts.SoftwareFallbackPPS),
			SoftwareFallbackPercent:      cloneUint8Ptr(m.Alerts.SoftwareFallbackPercent),
			CardDropsPerInterval:         cloneUint32Ptr(m.Alerts.CardDropsPerInterval),
			ConntrackUtilizationPercent:  cloneUint8Ptr(m.Alerts.ConntrackUtilizationPercent),
			ConntrackIPv6DestinationsMax: cloneUint32Ptr(m.Alerts.ConntrackIPv6DestinationsMax),
		}
	}

	return &copied
}

func cloneUint32Ptr(value *uint32) *uint32 {
	if value == nil {
		return nil
	}

	return new(*value)
}

func cloneUint8Ptr(value *uint8) *uint8 {
	if value == nil {
		return nil
	}

	return new(*value)
}

// OpenFlowConfig specifies a local management socket and forwarding rules.
type OpenFlowConfig struct {
	UpdateTimeoutMillis uint32                             `json:"update-timeout-millis"`
	ReconnectMaxMillis  uint32                             `json:"reconnect-max-millis"`
	Mappings            map[string]config.NPTv6Translation `json:"-"`
	Socket              string                             `json:"socket"`
	Flows               []Flow                             `json:"flow"`
	Groups              []Group                            `json:"group"`
}

// ForEachRoute expands one OpenFlow template rule across matching learned
// internal BGP routes.
type ForEachRoute struct {
	Family         string `json:"family"`
	Community      string `json:"community,omitempty"`
	LargeCommunity string `json:"large-community,omitempty"`
}

// Flow matches packets in one OpenFlow table and defines their actions.
type Flow struct {
	Connection   string        `json:"connection,omitempty"`
	ForEachRoute *ForEachRoute `json:"for-each-route,omitempty"`
	Match        *Match        `json:"match,omitempty"`
	Actions      []Action      `json:"action,omitempty"`
	Condition    *Condition    `json:"condition,omitempty"`
	Name         string        `json:"name"`
	Table        uint8         `json:"table"`
	Priority     uint16        `json:"priority"`
}

// Group uses a logical ID that flows reference across OpenFlow tables.
type Group struct {
	ID                 uint32    `json:"id"`
	Type               GroupType `json:"type"`
	SelectionMethod    string    `json:"selection-method"`
	SelectionParameter uint64    `json:"selection-parameter,string"`
	Buckets            []Bucket  `json:"bucket"`
}

// GroupType determines how OpenFlow executes a group's action buckets.
type GroupType string

// OpenFlow defines these group types.
const (
	GroupAll          GroupType = "all"
	GroupSelect       GroupType = "select"
	GroupIndirect     GroupType = "indirect"
	GroupFastFailover GroupType = "fast-failover"
)

// Bucket applies actions before sending packets to its output port.
type Bucket struct {
	Connection string     `json:"connection,omitempty"`
	Actions    []Action   `json:"action,omitempty"`
	Condition  *Condition `json:"condition,omitempty"`
	WatchPort  string     `json:"watch-port,omitempty"`
	WatchGroup *uint32    `json:"watch-group,omitempty"`
	ID         uint32     `json:"id"`
	Weight     *uint16    `json:"weight"`
}

// Condition includes a flow or bucket according to connection health.
// An unknown verdict preserves its current membership in OVS.
type Condition struct {
	Family              string `json:"family"`
	HealthyConnection   string `json:"healthy-connection,omitempty"`
	UnhealthyConnection string `json:"unhealthy-connection,omitempty"`
}

// ConnectionID returns the WAN connection to look up in the health snapshot.
//
// For a backup route that activates when wan-a fails, read wan-a's verdict
// even if the route sends traffic through wan-b.
//
// Example:
//
//	Condition{UnhealthyConnection: "wan-a"} -> "wan-a"
func (condition Condition) ConnectionID() string {
	if condition.UnhealthyConnection != "" {
		return condition.UnhealthyConnection
	}

	return condition.HealthyConnection
}

// Port pairs a single-interface OVSDB Port row with its requested OpenFlow
// number, MTU, and driver options.
type Port struct {
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	OFPortRequest *int     `json:"ofport-request,omitempty"`
	MTU           *int     `json:"mtu,omitempty"`
	BFD           *BFD     `json:"bfd,omitempty"`
	Options       []Option `json:"options"`
}

// BFD pairs an OVS port with a WAN health probe. Zero timer values leave
// the corresponding settings to Open vSwitch.
type BFD struct {
	bfd.Timers

	Connection string `json:"connection"`
}

// Option stores one key-value entry for an OVSDB Interface.options map.
type Option struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}
