// Package ovsconfig models the Open vSwitch settings in WANCONFIG.
// OVSDB settings define the bridge and its ports. OpenFlow settings define
// packet matches, actions, and group buckets within that bridge.
package ovsconfig

import (
	"goodkind.io/mwan/gateway/internal/bfd"
	"goodkind.io/mwan/gateway/internal/config"
)

// Schema defaults for OVS timing fields in milliseconds.
const (
	DefaultStartupTimeoutMillis = 10000
	DefaultStatusPollMillis     = 50
	DefaultPortRetryMaxMillis   = 300000
	DefaultUpdateTimeoutMillis  = 10000
	DefaultReconnectMaxMillis   = 1000
)

// Config specifies a local database, bridge, and ports.
type Config struct {
	Socket             string          `json:"database-socket"`
	TimeoutMillis      uint32          `json:"startup-timeout-millis"`
	StatusPollMillis   uint32          `json:"status-poll-millis"`
	PortRetryMaxMillis uint32          `json:"port-retry-max-millis"`
	Bridge             string          `json:"bridge"`
	DatapathType       string          `json:"datapath-type"`
	Offload            string          `json:"offload"`
	Ports              []Port          `json:"port"`
	OpenFlow           *OpenFlowConfig `json:"openflow"`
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

// Flow matches packets in one OpenFlow table and defines their actions.
type Flow struct {
	Connection string     `json:"connection,omitempty"`
	Match      []Match    `json:"match,omitempty"`
	Actions    []Action   `json:"action,omitempty"`
	Condition  *Condition `json:"condition,omitempty"`
	Name       string     `json:"name"`
	Table      uint8      `json:"table"`
	Priority   uint16     `json:"priority"`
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

// Match pairs an ovs-ofctl field or protocol keyword with an optional value
// and mask.
type Match struct {
	Field string `json:"field"`
	Value string `json:"value,omitempty"`
}

// Action specifies one operation in the configured execution order.
type Action struct {
	ID       uint32 `json:"id"`
	Name     string `json:"name"`
	Argument string `json:"argument,omitempty"`
}

// Condition includes a flow or bucket according to connection health.
// An unknown verdict preserves its current membership in OVS.
type Condition struct {
	HealthyConnection   string `json:"healthy-connection,omitempty"`
	UnhealthyConnection string `json:"unhealthy-connection,omitempty"`
}

// ConnectionID returns the WAN connection to look up in the health snapshot.
//
// For a backup route that activates when wan-a fails, read wan-a's verdict
// even if the route sends traffic through wan-b.
//
//	condition := Condition{UnhealthyConnection: "wan-a"}
//	verdict := snapshot.Health[condition.ConnectionID()].Verdict
//	fmt.Println(verdict)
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
