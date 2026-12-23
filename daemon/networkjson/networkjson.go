// Package networkjson loads the gateway's network configuration: the provider
// inventory, each provider's routing slots, translation prefix, static
// mappings, health probe, and link identity, and the group-wide translation,
// internal link, and probe timeout. The file uses the model's JSON encoding.
// Validation against the installed schema runs before the loader reads values.
// The daemon and the management surface share one network tree after load.
//
// Decode and semantic checks compile without cgo.
// Use [networkload.Load] when native file loading requires libyang validation.
//
// WANCONFIG uses Linux or OVS forwarding. Both paths load interface
// intent before projecting settings for the daemon and management surface.
package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"
	"strings"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/dataplane/ovs/ovsconfig"
	"goodkind.io/mwan/daemon/yangpub/schema"
)

// DefaultPath is where the deploy writes the network configuration.
const DefaultPath = "/etc/mwan/network.json"

// DefaultSchemaDir is where the wanconfig stack deploy installs the model
// files.
const DefaultSchemaDir = schema.InstallDir

// document mirrors the model's JSON encoding. Each scalar the daemon needs is
// a pointer. The loader rejects an absent leaf.
type document struct {
	Interfaces interfaces `json:"ietf-interfaces:interfaces"`
}

type interfaces struct {
	OVS           *ovsWire      `json:"goodkind-mwan-steering:ovs"`
	Dataplane     string        `json:"goodkind-mwan-steering:dataplane"`
	Interface     []ifaceEntry  `json:"interface"`
	SteeringGroup steeringGroup `json:"goodkind-mwan-steering:steering-group"`
}

type ifaceEntry struct {
	Name         string             `json:"name"`
	Type         string             `json:"type"`
	Enabled      *bool              `json:"enabled"`
	ConnectionID string             `json:"goodkind-mwan-steering:connection-id"`
	Owner        string             `json:"goodkind-mwan-steering:owner"`
	LinkFiles    string             `json:"goodkind-mwan-steering:link-files"`
	LeaseStore   string             `json:"goodkind-mwan-steering:lease-store"`
	Link         *linkIdentity      `json:"goodkind-mwan-steering:link"`
	Networkd     *networkdContainer `json:"goodkind-mwan-steering:networkd"`
	IPv4         *familyV4          `json:"ietf-ip:ipv4"`
	IPv6         *familyV6          `json:"ietf-ip:ipv6"`
	WAN          *wan               `json:"goodkind-mwan-steering:wan"`
	Steering     *steering          `json:"goodkind-mwan-steering:steering"`
}

// The two values the link-files leaf takes.
const (
	linkFilesRendered     = "rendered"
	linkFilesHandAuthored = "hand-authored"
)

// linkIdentity is the link container: how the device is matched, the address
// set on it, and the VLAN it is created as. The vlan container has presence,
// so a pointer distinguishes absent from present.
type linkIdentity struct {
	Match           *linkMatch  `json:"match"`
	HardwareAddress string      `json:"hardware-address"`
	MTU             *uint32     `json:"mtu"`
	VLAN            *linkVLAN   `json:"vlan"`
	BridgeMaster    string      `json:"bridge-master"`
	Tunnel          *linkTunnel `json:"tunnel"`
}

type linkTunnel struct {
	Protocol      string         `json:"protocol"`
	Underlay      string         `json:"underlay"`
	RemoteAddress string         `json:"remote-address"`
	LocalAddress  string         `json:"local-address"`
	TTL           *uint8         `json:"ttl"`
	Options       []tunnelOption `json:"options"`
}

type linkMatch struct {
	Driver          string `json:"driver"`
	HardwareAddress string `json:"hardware-address"`
}

// The integer widths of the link, family, and free-form wire types are the
// model's own, so the decoder refuses a value outside them and the loader
// never narrows one.
type linkVLAN struct {
	Parent string  `json:"parent"`
	ID     *uint16 `json:"id"`
}

// networkdContainer mirrors the free-form layer: per unit file kind, an
// ordered list of sections, each an ordered list of key and value lines.
type networkdContainer struct {
	Files []networkdFile `json:"file"`
}

type networkdFile struct {
	Kind     string            `json:"kind"`
	Sections []networkdSection `json:"section"`
}

type networkdSection struct {
	Index   *uint16         `json:"index"`
	Name    string          `json:"name"`
	Entries []networkdEntry `json:"entry"`
}

type networkdEntry struct {
	Index *uint16 `json:"index"`
	Key   string  `json:"key"`
	Value string  `json:"value"`
}

// familyWire is what the two published per-family containers share: the
// forwarding flag and address list the published model defines, and the
// leaves the steering module adds under its own namespace.
type familyWire struct {
	Enabled     *bool              `json:"enabled"`
	Forwarding  *bool              `json:"forwarding"`
	Address     []ipAddress        `json:"address"`
	DHCP        *bool              `json:"goodkind-mwan-steering:dhcp"`
	Gateway     string             `json:"goodkind-mwan-steering:gateway"`
	RouteMetric *uint32            `json:"goodkind-mwan-steering:route-metric"`
	Routes      []routeWire        `json:"goodkind-mwan-steering:route"`
	Resolver    *resolver          `json:"goodkind-mwan-steering:resolver"`
	Translation *familyTranslation `json:"goodkind-mwan-steering:translation"`
}

type routeWire struct {
	Destination string  `json:"destination"`
	Gateway     string  `json:"gateway"`
	TableID     *uint32 `json:"table-id"`
	Metric      uint32  `json:"metric"`
}

type resolver struct {
	DNSServers    []string `json:"dns"`
	SearchDomains []string `json:"search"`
}

type familyV4 struct {
	familyWire

	SourceAddresses []string `json:"goodkind-mwan-steering:source-addresses"`
	DHCPv4          *dhcpv4  `json:"goodkind-mwan-steering:dhcpv4"`
}

type dhcpv4 struct {
	ClientID  string `json:"client-id"`
	UseDNS    *bool  `json:"use-dns"`
	UseRoutes *bool  `json:"use-routes"`
}

type familyV6 struct {
	familyWire

	AcceptRA             *bool               `json:"goodkind-mwan-steering:accept-ra"`
	AutoConf             *bool               `json:"goodkind-mwan-steering:autoconf"`
	AcceptRADefaultRoute *bool               `json:"goodkind-mwan-steering:accept-ra-default-route"`
	UseRADNS             *bool               `json:"goodkind-mwan-steering:use-ra-dns"`
	Delegation           *delegation         `json:"goodkind-mwan-steering:delegation"`
	DHCPv6               *dhcpv6             `json:"goodkind-mwan-steering:dhcpv6-client"`
	ForwardingAddresses  []forwardingAddress `json:"goodkind-mwan-steering:forwarding-address"`
}

type forwardingAddress struct {
	Address  string `json:"address"`
	Delivery string `json:"delivery"`
}

type dhcpv6 struct {
	DUIDType       string  `json:"duid-type"`
	DUID           string  `json:"duid"`
	IANAIAID       *uint32 `json:"address-iaid"`
	IAPDIAID       *uint32 `json:"prefix-iaid"`
	RequestAddress *bool   `json:"request-address"`
	RequestPrefix  *bool   `json:"request-prefix"`
	WithoutRA      string  `json:"without-ra"`
	UseDNS         *bool   `json:"use-dns"`
}

type ipAddress struct {
	IP           string `json:"ip"`
	PrefixLength *uint8 `json:"prefix-length"`
}

type delegation struct {
	Hint                  string  `json:"hint"`
	DUIDType              string  `json:"duid-type"`
	DUID                  string  `json:"duid"`
	WithoutRA             string  `json:"without-ra"`
	UseDelegatedPrefix    *bool   `json:"use-delegated-prefix"`
	RouterLifetimeSeconds *uint32 `json:"router-lifetime-seconds"`
	IAID                  *uint32 `json:"iaid"`
}

// steering is the member's steering properties: which tier it sits in and how
// much of that tier's traffic it takes. Both are pointers so an absent leaf is
// distinguishable from a zero the daemon would act on. Tier zero is the
// preferred tier, and weight zero would make the balancer's divisor wrong.
type steering struct {
	Enabled *bool `json:"enabled"`
	Tier    *int  `json:"tier"`
	Weight  *int  `json:"weight"`
}

type wan struct {
	Name       string `json:"name"`
	TableID    *int   `json:"table-id"`
	FwMark     *int   `json:"fw-mark"`
	FwMarkPrio *int   `json:"fw-mark-prio"`
	FromPrio   *int   `json:"from-prio"`
	// V4Source is decoded only to be refused: the daemon derives the source
	// pin from the link's static address, and a document that still types the
	// leaf would let inventory and the address disagree.
	V4Source    string           `json:"v4-source"`
	ForcedDSCP  *int             `json:"forced-dscp"`
	Health      *health          `json:"health"`
	BGPSessions []bgpSessionWire `json:"bgp-session"`
}

type staticMapping struct {
	External string `json:"external"`
	Internal string `json:"internal"`
	Delivery string `json:"delivery"`
}

type health struct {
	Enabled            *bool    `json:"enabled"`
	PingCount          *int     `json:"ping-count"`
	SuccessThreshold   *int     `json:"success-threshold"`
	FailureThreshold   *int     `json:"failure-threshold"`
	RecoveryThreshold  *int     `json:"recovery-threshold"`
	CheckInterval      *int     `json:"check-interval"`
	TargetsV4          []string `json:"targets-v4"`
	TargetsV6          []string `json:"targets-v6"`
	HTTPURLs           []string `json:"http-urls"`
	RequiredInterfaces []string `json:"required-interfaces,omitempty"`
}

type steeringGroup struct {
	HashMode       string        `json:"hash-mode"`
	ReservedTables []int         `json:"reserved-tables"`
	Routes         routes        `json:"routes"`
	Policies       []policyWire  `json:"policy"`
	Firewall       *firewallWire `json:"firewall"`
	Health         groupHealth   `json:"health"`
}

type routes struct {
	InternalInterfaces []string `json:"internal-interface"`
	InternalNetworksV4 []string `json:"internal-network-v4"`
}

type groupHealth struct {
	ProbeTimeout *int `json:"probe-timeout"`
}

// Config is the network tree from one file, in the shape the daemon's
// configuration struct stores.
type Config struct {
	OVS              *ovsconfig.Config
	Firewall         firewall.Config
	FirewallBaseline *firewall.BaselineConfig

	InternalInterfaces    []string
	InternalNetworksV4    []string
	HashMode              string
	ReservedTables        []int
	ProbeTimeoutMillis    int
	WAN                   map[string]config.DaemonWANEntry
	Health                map[string]config.DaemonHealthWANSection
	ConnectionIDs         map[string]connectionid.ID
	ExplicitConnectionIDs map[string]connectionid.ID
	Connections           []interfaceintent.Connection
	Claims                []interfaceintent.Claim
	Rejected              []Rejection
}

// Rejection records one provider entry the loader refused and the reason.
// Provider is empty when the entry states no provider name.
type Rejection struct {
	Interface string
	Provider  string
	Err       error
}

// kernelReservedTables are the routing tables the kernel owns: unspecified,
// default, main, and local. They are not inventory values, so they are reserved
// here rather than typed into the reserved-tables leaf-list, which carries only
// the tables this gateway's other software claims.
var (
	errMissingInternalInterfaces = errors.New(
		"steering-group/routes/internal-interface is required",
	)
	errMissingInternalNetworks = errors.New(
		"steering-group/routes/internal-network-v4 is required",
	)
	errMissingHashMode        = errors.New("steering-group/hash-mode is required")
	errEmptyRequiredInterface = errors.New(
		"health/required-interfaces cannot contain an empty interface name",
	)
	errDuplicateRequiredInterface = errors.New("health/required-interfaces entry is duplicated")
)

var kernelReservedTables = []int{0, 253, 254, 255}

var errMissingOVS = errors.New("dataplane ovs requires OVS settings")

// build turns the decoded document into the daemon's shape, rejecting a value
// the schema cannot require. The schema makes a provider's name mandatory and
// bounds the table id and firewall mark; it leaves the rest optional, because a
// leaf's type cannot see its siblings. The daemon needs every routing number
// and every group-wide value, so those checks live here. It does not need a
// translation prefix: a provider that delegates nothing carries none, and
// every module that reads one already treats an absent prefix as no
// translation.
func build(doc *document) (*Config, error) {
	loaded := newWANNetworkConfig(doc)
	if doc.Interfaces.Dataplane == "ovs" {
		if doc.Interfaces.OVS == nil {
			return nil, errMissingOVS
		}

		loaded.OVS = doc.Interfaces.OVS.config()
	}

	if loaded.OVS == nil {
		if err := loadKernelSettings(doc, loaded); err != nil {
			return nil, err
		}
	}

	if err := loadConnections(doc, loaded); err != nil {
		return nil, err
	}

	if loaded.OVS != nil {
		return buildOVSHost(doc, loaded)
	}

	byName := make(map[string]interfaceintent.Connection, len(loaded.Connections))
	for _, connection := range loaded.Connections {
		byName[connection.Name] = connection
	}

	if err := compileProviderProjections(doc.Interfaces.Interface, byName, loaded); err != nil {
		return nil, err
	}

	loaded.Connections = acceptedConnections(loaded.Connections, loaded.WAN)
	if err := validateActiveDependencies(loaded.Connections); err != nil {
		return nil, err
	}

	if len(loaded.WAN) == 0 {
		if len(loaded.Rejected) > 0 {
			slog.Error(
				"networkjson: every provider entry was rejected; nothing to steer",
				"rejected",
				len(loaded.Rejected),
				"err",
				loaded.Rejected[0].Err,
			)

			return nil, fmt.Errorf(
				"every provider entry was rejected; the first: %w",
				loaded.Rejected[0].Err,
			)
		}

		return nil, errNoProviderDeclared
	}

	if err := checkProviderSet(loaded); err != nil {
		return nil, err
	}

	return finishNetwork(doc, loaded, loaded.WAN)
}

var (
	errNoProviderDeclared  = errors.New("no interface declares a provider")
	errMissingProbeTimeout = errors.New("steering-group/health/probe-timeout is required")
	errForcedDSCPTaken     = errors.New("is already taken by wan")
	errRoutingSlotTaken    = errors.New("is already taken by wan")
	errPrioritySlotTaken   = errors.New("is already taken by wan")
	errTableIDReserved     = errors.New("table-id is reserved")
	errWeightTooSmall      = errors.New("steering/weight must be at least 1")
	errStaticMappingIPv4   = errors.New("static-mapping requires IPv4 addresses")
	errStaticMappingDup    = errors.New("static-mapping external address is duplicated")
	errProviderNoName      = errors.New("interface carries a provider with no name")
	errProviderFieldReq    = errors.New("is required")
	errV4SourceDerived     = errors.New(
		"v4-source is derived from the link's static ipv4 address and must not be typed",
	)
	errSteeringRequired  = errors.New("steering is required")
	errSteeringTierReq   = errors.New("steering/tier is required")
	errSteeringWeightReq = errors.New("steering/weight is required")
	errSteeringTierRange = errors.New("steering/tier is outside 0 to 255")
	errHealthEnabledReq  = errors.New("health/enabled is required")
	errHealthCountReq    = errors.New("health field is required")
)

func finishNetwork(
	doc *document,
	loaded *Config,
	policyProviders map[string]config.DaemonWANEntry,
) (*Config, error) {
	claims, err := compileClaims(loaded.Connections, policyProviders)
	if err != nil {
		return nil, err
	}

	firewallConfig, err := buildFirewall(doc, loaded)
	if err != nil {
		return nil, err
	}

	loaded.Firewall = firewallConfig
	loaded.Claims = claims

	return loaded, nil
}

func loadKernelSettings(doc *document, loaded *Config) error {
	group := doc.Interfaces.SteeringGroup

	if len(loaded.InternalInterfaces) == 0 {
		return errMissingInternalInterfaces
	}

	if len(loaded.InternalNetworksV4) == 0 {
		return errMissingInternalNetworks
	}

	if loaded.HashMode == "" {
		return errMissingHashMode
	}

	if group.Health.ProbeTimeout == nil {
		return errMissingProbeTimeout
	}

	loaded.ProbeTimeoutMillis = *group.Health.ProbeTimeout

	return nil
}

func loadConnections(doc *document, loaded *Config) error {
	group := doc.Interfaces.SteeringGroup
	ids, explicitIDs, err := normalizeConnectionIDs(doc.Interfaces.Interface)
	if err != nil {
		return err
	}

	loaded.ConnectionIDs = ids
	loaded.ExplicitConnectionIDs = explicitIDs
	connections, rejected, err := compileConnections(
		doc.Interfaces.Interface,
		ids,
		loaded.InternalInterfaces,
		group.Firewall,
	)
	if err != nil {
		return err
	}

	loaded.Connections = connections
	loaded.Rejected = append(loaded.Rejected, rejected...)

	return nil
}

func acceptedConnections(
	connections []interfaceintent.Connection,
	providers map[string]config.DaemonWANEntry,
) []interfaceintent.Connection {
	active := connections[:0]
	for _, connection := range connections {
		if connection.Roles&interfaceintent.RoleProvider != 0 {
			if _, accepted := providers[connection.ID.String()]; !accepted {
				continue
			}
		}

		active = append(active, connection)
	}

	return active
}

func newWANNetworkConfig(doc *document) *Config {
	group := doc.Interfaces.SteeringGroup

	var zeroFirewall firewall.Config

	return &Config{
		OVS:              nil,
		Firewall:         zeroFirewall,
		FirewallBaseline: nil,

		InternalInterfaces: group.Routes.InternalInterfaces,
		InternalNetworksV4: group.Routes.InternalNetworksV4,
		HashMode:           group.HashMode,
		ReservedTables:     group.ReservedTables,
		ProbeTimeoutMillis: 0,
		WAN: make(
			map[string]config.DaemonWANEntry,
			len(doc.Interfaces.Interface),
		),
		Health: make(
			map[string]config.DaemonHealthWANSection,
			len(doc.Interfaces.Interface),
		),
		ConnectionIDs:         make(map[string]connectionid.ID, len(doc.Interfaces.Interface)),
		ExplicitConnectionIDs: make(map[string]connectionid.ID),
		Connections:           nil,
		Claims:                nil,
		Rejected:              nil,
	}
}

func compileProviderProjections(
	entries []ifaceEntry,
	byName map[string]interfaceintent.Connection,
	loaded *Config,
) error {
	dscpOwners := make(map[int]string, len(entries))
	for _, entry := range entries {
		if entry.WAN == nil {
			continue
		}

		connection, accepted := byName[entry.Name]
		if !accepted {
			continue
		}

		connID := loaded.ConnectionIDs[entry.Name].String()

		routing, probe, err := buildProvider(entry)
		if err != nil {
			if entry.Owner == string(interfaceintent.OwnerMWAN) {
				slog.Error(
					"networkjson: MWAN-owned provider invalid",
					"interface",
					entry.Name,
					"err",
					err,
				)

				return fmt.Errorf("interface %s: %w", entry.Name, err)
			}

			loaded.Rejected = append(loaded.Rejected, rejectEntry(entry, err))

			continue
		}

		routing.V4Source = staticV4Source(connection)

		if entry.WAN.ForcedDSCP != nil {
			value := *entry.WAN.ForcedDSCP
			if owner, taken := dscpOwners[value]; taken {
				return fmt.Errorf(
					"wan %s: forced-dscp %d %w %s",
					connID,
					value,
					errForcedDSCPTaken,
					owner,
				)
			}

			dscpOwners[value] = connID
		}

		routing.ProviderName = entry.WAN.Name

		loaded.WAN[connID] = routing
		if probe != nil {
			loaded.Health[connID] = *probe
		}
	}

	return nil
}

// rejectEntry records one refused provider entry and logs it. The log line is
// the operator's first signal: the daemon starts without this provider, and
// the health state file and the served tree omit it.
func rejectEntry(entry ifaceEntry, err error) Rejection {
	provider := ""
	if entry.WAN != nil {
		provider = entry.WAN.Name
	}

	slog.Error(
		"networkjson: provider entry rejected; the daemon runs without it",
		"interface",
		entry.Name,
		"provider",
		provider,
		"err",
		err,
	)

	return Rejection{Interface: entry.Name, Provider: provider, Err: err}
}

// checkProviderSet runs the checks that need the whole provider set rather than
// one entry: every routing number is unique across providers (fw-mark-prio and
// from-prio share one namespace, since both select an ip rule by priority), no
// provider sits on a reserved table, and every weight is at least one. Nothing
// derives these numbers, so a typo in inventory has no other place to surface.
// A failure here stops the daemon before it writes anything to the kernel,
// which is the existing failure contract for a bad configuration.
func checkProviderSet(loaded *Config) error {
	reserved := reservedProviderTables(loaded.ReservedTables)

	names := make([]string, 0, len(loaded.WAN))
	for name := range loaded.WAN {
		names = append(names, name)
	}

	slices.Sort(names)

	slots := []struct {
		leaf  string
		value func(entry config.DaemonWANEntry) int
	}{
		{leaf: "table-id", value: func(entry config.DaemonWANEntry) int { return entry.TableID }},
		{leaf: "fw-mark", value: func(entry config.DaemonWANEntry) int { return entry.FwMark }},
	}
	for _, slot := range slots {
		owner := make(map[int]string, len(names))
		for _, name := range names {
			value := slot.value(loaded.WAN[name])
			if taken, seen := owner[value]; seen {
				slog.Warn(
					"networkjson: duplicate provider routing slot",
					"provider",
					name,
					"leaf",
					slot.leaf,
					"value",
					value,
					"owner",
					taken,
				)

				return fmt.Errorf(
					"wan %s: %s %d %w %s",
					name,
					slot.leaf,
					value,
					errRoutingSlotTaken,
					taken,
				)
			}

			owner[value] = name
		}
	}

	if err := checkPrioritySlots(loaded, names); err != nil {
		return err
	}

	if err := checkMappedExternals(loaded, names); err != nil {
		return err
	}

	if err := checkBGPSessionSet(loaded, names); err != nil {
		return err
	}

	for _, name := range names {
		entry := loaded.WAN[name]
		if owner, isReserved := reserved[entry.TableID]; isReserved {
			slog.Warn(
				"networkjson: provider table id is reserved",
				"provider",
				name,
				"table_id",
				entry.TableID,
				"owner",
				owner,
			)

			return fmt.Errorf("wan %s: %w: %d (%s)", name, errTableIDReserved, entry.TableID, owner)
		}

		// The schema already ranges weight at 1..max, so libyang rejects a zero
		// before build ever runs, and no test through Load can reach this branch
		// today. It stays as a decode-boundary guard: checkProviderSet is the
		// one place that reasons about the whole provider set, and a schema
		// revision that drops or loosens the range must not silently let a
		// zero-weight provider through it.
		if entry.Weight < 1 {
			slog.Warn(
				"networkjson: provider weight below minimum",
				"provider",
				name,
				"weight",
				entry.Weight,
			)

			return fmt.Errorf("wan %s: %w: got %d", name, errWeightTooSmall, entry.Weight)
		}
	}

	return nil
}

// fw-mark-prio and from-prio both select an ip rule by the same numeric
// priority, and the routing module already treats them as one slot space,
// so they are checked against one shared set rather than two independent
// ones. That set catches a collision across providers and a collision
// between a single provider's own two leaves, whichever leaf is checked
// second.
func checkPrioritySlots(loaded *Config, names []string) error {
	type priorityOwner struct {
		provider string
		leaf     string
	}

	priorityLeaves := []struct {
		leaf  string
		value func(entry config.DaemonWANEntry) int
	}{
		{
			leaf:  "fw-mark-prio",
			value: func(entry config.DaemonWANEntry) int { return entry.FwMarkPrio },
		},
		{leaf: "from-prio", value: func(entry config.DaemonWANEntry) int { return entry.FromPrio }},
	}

	priorityOwners := make(map[int]priorityOwner, len(names)*len(priorityLeaves))
	for _, name := range names {
		entry := loaded.WAN[name]

		for _, priorityLeaf := range priorityLeaves {
			value := priorityLeaf.value(entry)
			if taken, seen := priorityOwners[value]; seen {
				slog.Warn(
					"networkjson: duplicate provider priority slot",
					"provider",
					name,
					"leaf",
					priorityLeaf.leaf,
					"value",
					value,
					"owner",
					taken.provider,
					"owner_leaf",
					taken.leaf,
				)

				return fmt.Errorf(
					"wan %s: %s %d %w %s's %s",
					name,
					priorityLeaf.leaf,
					value,
					errPrioritySlotTaken,
					taken.provider,
					taken.leaf,
				)
			}

			priorityOwners[value] = priorityOwner{provider: name, leaf: priorityLeaf.leaf}
		}
	}

	return nil
}

// buildStaticMappings parses one provider's static mappings. The schema types
// both addresses before this runs, so an address that does not parse means the
// document reached the loader unvalidated; it is refused rather than dropped.
func buildStaticMappings(label string, entries []staticMapping) ([]config.StaticMapping, error) {
	if len(entries) == 0 {
		return nil, nil
	}

	mappings := make([]config.StaticMapping, 0, len(entries))
	for _, entry := range entries {
		external, err := netip.ParseAddr(entry.External)
		if err != nil {
			slog.Error(
				"networkjson: static-mapping external unparsable",
				"wan",
				label,
				"external",
				entry.External,
				"err",
				err,
			)

			return nil, fmt.Errorf("%s: static-mapping external %q: %w", label, entry.External, err)
		}

		internal, err := netip.ParseAddr(entry.Internal)
		if err != nil {
			slog.Error(
				"networkjson: static-mapping internal unparsable",
				"wan",
				label,
				"internal",
				entry.Internal,
				"err",
				err,
			)

			return nil, fmt.Errorf("%s: static-mapping internal %q: %w", label, entry.Internal, err)
		}

		if !external.Is4() || !internal.Is4() {
			return nil, fmt.Errorf("%s: %w", label, errStaticMappingIPv4)
		}

		for _, existing := range mappings {
			if existing.External == external {
				return nil, fmt.Errorf("%s: %w: %s", label, errStaticMappingDup, external)
			}
		}

		mappings = append(
			mappings,
			config.StaticMapping{
				External: external,
				Internal: internal,
				Delivery: interfaceintent.AddressDelivery(entry.Delivery),
			},
		)
	}

	return mappings, nil
}

// parseAddress parses one address leaf, naming the leaf when it fails.
func parseAddress(label string, leaf string, raw string) (netip.Addr, error) {
	parsed, err := netip.ParseAddr(raw)
	if err != nil {
		slog.Error(
			"networkjson: address unparsable",
			"entry",
			label,
			"leaf",
			leaf,
			"value",
			raw,
			"err",
			err,
		)

		return netip.Addr{}, fmt.Errorf("%s: %s %q: %w", label, leaf, raw, err)
	}

	return parsed, nil
}

func buildProvider(
	entry ifaceEntry,
) (config.DaemonWANEntry, *config.DaemonHealthWANSection, error) {
	provider := entry.WAN
	if provider.Name == "" {
		slog.Warn("networkjson: provider missing name", "interface", entry.Name)

		return config.DaemonWANEntry{}, nil, fmt.Errorf(
			"interface %q: %w",
			entry.Name,
			errProviderNoName,
		)
	}

	label := "wan " + provider.Name

	if err := validateProviderFields(label, provider); err != nil {
		return config.DaemonWANEntry{}, nil, err
	}

	tier, weight, err := buildSteering(label, entry.Steering)
	if err != nil {
		return config.DaemonWANEntry{}, nil, err
	}

	policyV4, err := buildTranslationV4(label+" ipv4", entry)
	if err != nil {
		return config.DaemonWANEntry{}, nil, err
	}

	policyV6, err := buildTranslationV6(label+" ipv6", entry)
	if err != nil {
		return config.DaemonWANEntry{}, nil, err
	}

	sessions, err := buildBGPSessions(label, entry)
	if err != nil {
		return config.DaemonWANEntry{}, nil, err
	}

	forcedDSCP := 0
	if provider.ForcedDSCP != nil {
		forcedDSCP = *provider.ForcedDSCP
	}

	routing := config.DaemonWANEntry{
		ProviderName:  provider.Name,
		Iface:         entry.Name,
		TableID:       *provider.TableID,
		FwMark:        *provider.FwMark,
		FwMarkPrio:    *provider.FwMarkPrio,
		FromPrio:      *provider.FromPrio,
		TranslationV4: policyV4,
		TranslationV6: policyV6,
		// The caller fills the source pin from the link specification, which
		// buildLink builds after this returns.
		V4Source:         "",
		LinkFiles:        entry.LinkFiles,
		ForcedDSCP:       forcedDSCP,
		SelectionEnabled: entry.Steering.Enabled,
		Tier:             tier,
		Weight:           weight,
		BGPSessions:      sessions,
	}
	if provider.Health == nil {
		return routing, nil, nil
	}

	probe, err := buildHealth(label, provider.Health)
	if err != nil {
		return config.DaemonWANEntry{}, nil, err
	}

	return routing, probe, nil
}

func validateProviderFields(label string, provider *wan) error {
	numbers := []struct {
		leaf  string
		value *int
	}{
		{leaf: "table-id", value: provider.TableID},
		{leaf: "fw-mark", value: provider.FwMark},
		{leaf: "fw-mark-prio", value: provider.FwMarkPrio},
		{leaf: "from-prio", value: provider.FromPrio},
	}
	for _, number := range numbers {
		if number.value == nil {
			slog.Warn(
				"networkjson: provider missing required field",
				"wan",
				label,
				"leaf",
				number.leaf,
			)

			return fmt.Errorf("%s: %s %w", label, number.leaf, errProviderFieldReq)
		}
	}

	if provider.V4Source != "" {
		slog.Warn("networkjson: provider sets derived v4-source", "wan", label)

		return fmt.Errorf("%s: %w", label, errV4SourceDerived)
	}

	return nil
}

// buildSteering reads one provider's tier and weight. The schema cannot require
// the container, because an interface carrying no provider must be free of it,
// and the schema's weight default fills only the served tree rather than the
// file this decodes. Both values are therefore required here: a provider with
// no tier cannot be placed in the failover order, and one with no weight cannot
// be given a share of its tier.
func buildSteering(label string, member *steering) (uint8, int, error) {
	if member == nil {
		slog.Warn("networkjson: missing steering container", "wan", label)

		return 0, 0, fmt.Errorf("%s: %w", label, errSteeringRequired)
	}

	if member.Tier == nil {
		slog.Warn("networkjson: missing steering tier", "wan", label)

		return 0, 0, fmt.Errorf("%s: %w", label, errSteeringTierReq)
	}

	if member.Weight == nil {
		slog.Warn("networkjson: missing steering weight", "wan", label)

		return 0, 0, fmt.Errorf("%s: %w", label, errSteeringWeightReq)
	}

	tier := *member.Tier
	if tier < 0 || tier > int(^uint8(0)) {
		slog.Warn("networkjson: steering tier out of range", "wan", label, "tier", tier)

		return 0, 0, fmt.Errorf("%s: %w: %d", label, errSteeringTierRange, tier)
	}

	return uint8(tier), *member.Weight, nil
}

// buildHealth reads one provider's probe. Every setting of an enabled probe is
// required, matching the daemon's rule that an enabled provider fully specifies
// its policy rather than inheriting a module-wide default. A disabled probe is
// the second of the two ways a provider goes unprobed, beside carrying no
// health container at all. The daemon runs none of its settings, so it needs
// nothing beyond the flag, but it keeps every setting the file carries: the
// management surface serves the probe from this section, and a setting dropped
// here would make the served tree disagree with the file.
func buildHealth(label string, probe *health) (*config.DaemonHealthWANSection, error) {
	if probe.Enabled == nil {
		slog.Warn("networkjson: health probe missing enabled flag", "wan", label)

		return nil, fmt.Errorf("%s: %w", label, errHealthEnabledReq)
	}

	requiredInterfaces, err := buildRequiredInterfaces(label, probe.RequiredInterfaces)
	if err != nil {
		return nil, err
	}

	section := &config.DaemonHealthWANSection{
		Enabled:              *probe.Enabled,
		PingCount:            probe.PingCount,
		SuccessThreshold:     probe.SuccessThreshold,
		CheckIntervalSeconds: probe.CheckInterval,
		FailureThreshold:     probe.FailureThreshold,
		RecoveryThreshold:    probe.RecoveryThreshold,
		TargetsV4:            probe.TargetsV4,
		TargetsV6:            probe.TargetsV6,
		HTTPURLs:             probe.HTTPURLs,
		RequiredInterfaces:   requiredInterfaces,
	}
	if !section.Enabled {
		return section, nil
	}

	counts := []struct {
		leaf  string
		value *int
	}{
		{leaf: "ping-count", value: probe.PingCount},
		{leaf: "success-threshold", value: probe.SuccessThreshold},
		{leaf: "failure-threshold", value: probe.FailureThreshold},
		{leaf: "recovery-threshold", value: probe.RecoveryThreshold},
		{leaf: "check-interval", value: probe.CheckInterval},
	}
	for _, count := range counts {
		if count.value == nil {
			slog.Warn(
				"networkjson: health probe missing required count",
				"wan",
				label,
				"leaf",
				count.leaf,
			)

			return nil, fmt.Errorf("%s: %w: %s", label, errHealthCountReq, count.leaf)
		}
	}

	return section, nil
}

func buildRequiredInterfaces(label string, values []string) ([]string, error) {
	if len(values) == 0 {
		return nil, nil
	}

	required := make([]string, 0, len(values))
	seen := make(map[string]bool, len(values))

	for _, value := range values {
		trimmed := strings.TrimSpace(value)
		if trimmed == "" {
			slog.Error(
				"networkjson: required health interface is empty",
				"wan",
				label,
				"err",
				errEmptyRequiredInterface,
			)

			return nil, fmt.Errorf("%s: %w", label, errEmptyRequiredInterface)
		}

		if seen[trimmed] {
			slog.Error(
				"networkjson: duplicate required health interface",
				"wan",
				label,
				"interface",
				trimmed,
				"err",
				errDuplicateRequiredInterface,
			)

			return nil, fmt.Errorf("%s: %w: %q", label, errDuplicateRequiredInterface, trimmed)
		}

		seen[trimmed] = true
		required = append(required, trimmed)
	}

	return required, nil
}

func reservedProviderTables(tables []int) map[int]string {
	reserved := make(map[int]string, len(tables)+len(kernelReservedTables))
	for _, table := range kernelReservedTables {
		reserved[table] = "the kernel"
	}

	for _, table := range tables {
		// Report a kernel reservation when WANCONFIG also reserves that table.
		if _, alreadyReserved := reserved[table]; !alreadyReserved {
			reserved[table] = "steering-group/reserved-tables"
		}
	}

	return reserved
}
