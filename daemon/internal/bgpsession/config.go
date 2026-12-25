// Package bgpsession defines the configuration of one external BGP session
// without importing a BGP implementation.
package bgpsession

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/daemon/internal/bfd"
)

// ExportMode selects the condition under which a session originates an
// export prefix, and validation rejects the zero value.
type ExportMode uint8

const (
	// ExportAlways originates the prefix whenever the session is eligible.
	ExportAlways ExportMode = iota + 1
	// ExportBackup originates the prefix only while the session is eligible
	// and the backup path is active.
	ExportBackup
)

const (
	// MinHoldSeconds is the shortest nonzero BGP hold time.
	MinHoldSeconds = 3
	// MinConnectRetrySeconds is the shortest wait between connection
	// attempts that the embedded speaker applies.
	MinConnectRetrySeconds = 2
	// MaxGracefulRestartSeconds is the largest value of the 12-bit restart
	// time field in the RFC 4724 capability.
	MaxGracefulRestartSeconds = 4095
	// KernelDefaultIPv6Metric is the metric Linux assigns to an IPv6 route
	// installed with metric 0.
	KernelDefaultIPv6Metric = 1024

	maxIPv6PrefixLength = 128
	maxHoldSeconds      = 65535

	exportAlwaysText     = "always"
	exportBackupText     = "backup"
	communityFormat      = "%d:%d"
	largeCommunityFormat = "%d:%d:%d"
)

var (
	errInvalidRouterID       = errors.New("router ID is not a usable IPv4 address")
	errMissingName           = errors.New("name is required")
	errMissingFamily         = errors.New("at least one address family is required")
	errUnsupportedFamily     = errors.New("address family is not supported")
	errDuplicateFamily       = errors.New("address family appears more than once")
	errMissingLocalASN       = errors.New("local ASN is required")
	errMissingRemoteASN      = errors.New("remote ASN is required")
	errInvalidPeerAddress    = errors.New("peer address is not a usable address")
	errMissingPeerPort       = errors.New("peer port is required")
	errAddressFamilyMismatch = errors.New(
		"local address and peer address use different address families",
	)
	errMissingKeepalive      = errors.New("keepalive timer is required")
	errHoldTimerRange        = errors.New("is outside the range")
	errKeepaliveExceedsHold  = errors.New("keepalive timer must be shorter than hold timer")
	errConnectRetryTooShort  = errors.New("connect retry timer is below minimum")
	errGracefulRestartTooBig = errors.New("graceful restart time exceeds maximum")
	errMissingInterface      = errors.New("interface is required when kernel tables are configured")
	errRouteMetricCollision  = errors.New("collides with the kernel default metric")
	errInvalidKernelTable    = errors.New("kernel table is not a valid table ID")
	errImportPrefixNotIPv6   = errors.New("import prefix is not an IPv6 prefix")
	errImportLengthBounds    = errors.New("import prefix has inconsistent length bounds")
	errExportPrefixNotIPv6   = errors.New("export prefix is not an IPv6 prefix")
	errDuplicateExportPrefix = errors.New("export prefix is configured more than once")
	errInvalidExportMode     = errors.New("export prefix has no valid export mode")
	errExportNextHopNotIPv6  = errors.New("export prefix next hop is not an IPv6 address")
	errIBGPPrepend           = errors.New("export prefix prepends the local ASN on an iBGP session")
)

// String formats an ExportMode into its YANG configuration token during
// BGP policy logging and validation.
//
// Valid modes return "always" or "backup"; any unrecognized value returns
// an empty string.
//
// Example:
//
//	Input:  ExportBackup mode on secondary WAN prefix 2001:db8:2::/48
//	Output: "backup".
func (m ExportMode) String() string {
	switch m {
	case ExportAlways:
		return exportAlwaysText
	case ExportBackup:
		return exportBackupText
	default:
		return ""
	}
}

// ParseExportMode parses a YANG export-mode string into an ExportMode when
// loading external BGP sessions from network.json.
//
// Accepts "always" and "backup"; any other string returns (0, false).
//
// Example:
//
//	Input:  export-mode leaf "always" in network.json
//	Output: ExportAlways and ok=true.
func ParseExportMode(text string) (ExportMode, bool) {
	for _, mode := range []ExportMode{ExportAlways, ExportBackup} {
		if mode.String() == text {
			return mode, true
		}
	}

	return 0, false
}

// Family keeps session configuration independent of GoBGP's protobuf types.
type Family uint8

const (
	// FamilyIPv6Unicast selects the ipv6-unicast YANG value, the only
	// supported session family.
	FamilyIPv6Unicast Family = iota + 1
)

const familyIPv6UnicastText = "ipv6-unicast"

// String formats a BGP address Family into its YANG enum token for session
// diagnostics and policy configuration.
//
// Returns "ipv6-unicast" for FamilyIPv6Unicast and an empty string for any
// unsupported value.
//
// Example:
//
//	Input:  FamilyIPv6Unicast on an external IPv6 peering session
//	Output: "ipv6-unicast".
func (f Family) String() string {
	if f == FamilyIPv6Unicast {
		return familyIPv6UnicastText
	}

	return ""
}

// ParseFamily parses a YANG bgp-session family leaf-list entry into a
// Family value during network.json decoding.
//
// Accepts "ipv6-unicast" and returns (0, false) for all other strings.
//
// Example:
//
//	Input:  family leaf "ipv6-unicast" from network.json
//	Output: FamilyIPv6Unicast and ok=true.
func ParseFamily(text string) (Family, bool) {
	if text == familyIPv6UnicastText {
		return FamilyIPv6Unicast, true
	}

	return 0, false
}

// ValidateRouterID checks that routerID is a valid non-unspecified IPv4
// address before starting a GoBGP speaker or external BGP session.
//
// Validated leaves router ID checks to callers because router ID comes from
// daemon config rather than network.json. Invalid values log a warning and
// return a wrapped error.
//
// Example:
//
//	Input:  router ID 198.51.100.1 from /etc/mwan/config.toml
//	Output: nil error allowing GoBGP speaker startup.
func ValidateRouterID(routerID netip.Addr) error {
	if !routerID.Is4() || routerID.IsUnspecified() {
		slog.Warn("invalid BGP router ID", "router_id", routerID, "err", errInvalidRouterID)

		return fmt.Errorf("%w: %s", errInvalidRouterID, routerID)
	}

	return nil
}

// Community is one standard BGP community in ASN:value form.
type Community struct {
	ASN   uint16
	Value uint16
}

// String formats a standard BGP community as "<ASN>:<Value>" for logging,
// GoBGP policy rendering, and canonical text round-tripping in
// ParseCommunity.
//
// Both ASN and Value are formatted as unsigned base-10 integers separated
// by a single colon with no leading zeros or whitespace.
//
// Example:
//
//	Input:  standard BGP community ASN 65001 value 100
//	Output: "65001:100".
func (c Community) String() string {
	return fmt.Sprintf(communityFormat, c.ASN, c.Value)
}

// ParseCommunity parses canonical "<ASN>:<Value>" text into a Community
// when decoding BGP export policies from network.json.
//
// Rejects leading zeros, whitespace, or out-of-range integers by requiring
// an exact round-trip match against Community.String.
//
// Example:
//
//	Input:  community string "65001:100"
//	Output: Community{ASN: 65001, Value: 100} and ok=true.
func ParseCommunity(text string) (Community, bool) {
	var community Community
	_, err := fmt.Sscanf(text, communityFormat, &community.ASN, &community.Value)

	return community, err == nil && community.String() == text
}

// LargeCommunity is one large BGP community in
// global-administrator:local-data-1:local-data-2 form.
type LargeCommunity struct {
	GlobalAdmin uint32
	LocalData1  uint32
	LocalData2  uint32
}

// String formats a BGP LargeCommunity as three colon-separated decimal
// integers for GoBGP export policy rules and logs.
//
// All three fields render in base 10 with no whitespace or leading zeros.
//
// Example:
//
//	Input:  large community 4200000001, 100, 200
//	Output: "4200000001:100:200".
func (c LargeCommunity) String() string {
	return fmt.Sprintf(largeCommunityFormat, c.GlobalAdmin, c.LocalData1, c.LocalData2)
}

// ParseLargeCommunity parses canonical three-part large community text when
// decoding BGP export policies from network.json.
//
// Rejects non-canonical formatting or overflow by verifying exact round-trip
// equality with LargeCommunity.String.
//
// Example:
//
//	Input:  large community string "4200000001:100:200"
//	Output: LargeCommunity(4200000001, 100, 200) and ok=true.
func ParseLargeCommunity(text string) (LargeCommunity, bool) {
	var community LargeCommunity
	_, err := fmt.Sscanf(
		text,
		largeCommunityFormat,
		&community.GlobalAdmin,
		&community.LocalData1,
		&community.LocalData2,
	)

	return community, err == nil && community.String() == text
}

// ImportRule accepts learned IPv6 prefixes inside Prefix with a prefix
// length between MinLength and MaxLength inclusive.
type ImportRule struct {
	Prefix    netip.Prefix
	MinLength uint8
	MaxLength uint8
}

// ExportRule configures a session to originate one IPv6 prefix, and the
// session sends LocalPreference only on an iBGP session.
type ExportRule struct {
	Prefix           netip.Prefix
	Mode             ExportMode
	LocalPreference  *uint32
	MED              *uint32
	PrependCount     uint8
	Communities      []Community
	LargeCommunities []LargeCommunity
	NextHop          netip.Addr
}

// BFD enables Bidirectional Forwarding Detection for a BGP neighbor.
// The speaker uses its defaults for omitted timers.
type BFD = bfd.Timers

// Config configures one external BGP session, where equal ASNs select iBGP
// and empty Tables disable kernel route installation.
type Config struct {
	Name string
	// RouterID supplies the speaker identity that GoBGP requires.
	RouterID         netip.Addr
	Families         []Family
	LocalASN         uint32
	RemoteASN        uint32
	PeerAddress      netip.Addr
	PeerPort         uint16
	LocalAddress     netip.Addr
	Interface        string
	MultihopTTL      uint8
	KeepaliveSeconds uint32
	HoldSeconds      uint32
	// ConnectRetrySeconds is the wait between connection attempts, and zero
	// selects the speaker default.
	ConnectRetrySeconds uint32
	// GracefulRestartSeconds is the RFC 4724 restart time that the session
	// advertises, and zero disables graceful restart.
	GracefulRestartSeconds uint32
	BFD                    *BFD
	Import                 []ImportRule
	Export                 []ExportRule
	Tables                 []int
	RouteMetric            uint32
}

// Internal reports whether LocalASN equals RemoteASN so session builders
// apply iBGP rules such as LocalPreference propagation.
//
// Equal non-zero ASNs indicate an internal peering session; differing ASNs
// indicate eBGP.
//
// Example:
//
//	Input:  LocalASN 65001 and RemoteASN 65001 on peer 2001:db8::2
//	Output: true selecting iBGP policy behavior.
func (c Config) Internal() bool {
	return c.LocalASN == c.RemoteASN
}

// Validated validates a BGP session Config and returns an isolated copy
// before starting an external GoBGP session.
//
// It checks ASNs, peer transport, timers, route metrics, kernel tables, and
// import/export prefix rules, cloning all slices and masking prefixes.
// Invalid settings log a warning and return a wrapped error.
//
// Example:
//
//	Input:  eBGP session on enwan0 to 2001:db8::1 with hold timer 90s
//	Output: normalized Config copy with masked prefixes and nil error.
func Validated(cfg Config) (Config, error) {
	var none Config
	if cfg.Name == "" {
		return none, errMissingName
	}

	if err := validateSessionIdentity(cfg); err != nil {
		return none, err
	}

	if err := validateSessionTransport(cfg); err != nil {
		return none, err
	}

	families, err := validatedFamilies(cfg.Families)
	if err != nil {
		return none, err
	}

	cfg.Families = families
	importRules, err := validatedImportRules(cfg.Import)
	if err != nil {
		return none, err
	}

	exportRules, err := validatedExportRules(cfg.Export, cfg.Internal())
	if err != nil {
		return none, err
	}

	cfg.Import = importRules
	cfg.Export = exportRules
	cfg.Tables = append([]int(nil), cfg.Tables...)
	if cfg.BFD != nil {
		if err := cfg.BFD.Validate(); err != nil {
			slog.Error("bgp session BFD timers invalid", "session", cfg.Name, "err", err)

			return none, fmt.Errorf("validate BFD timers: %w", err)
		}

		cfg.BFD = new(*cfg.BFD)
	}

	return cfg, nil
}

func validatedFamilies(families []Family) ([]Family, error) {
	if len(families) == 0 {
		return nil, errMissingFamily
	}

	validated := make([]Family, 0, len(families))
	for _, family := range families {
		if family.String() == "" {
			slog.Warn(
				"unsupported BGP address family",
				"family",
				family,
				"err",
				errUnsupportedFamily,
			)

			return nil, fmt.Errorf("%w: %d", errUnsupportedFamily, family)
		}

		if slices.Contains(validated, family) {
			slog.Warn("duplicate BGP address family", "family", family, "err", errDuplicateFamily)

			return nil, fmt.Errorf("%w: %s", errDuplicateFamily, family)
		}

		validated = append(validated, family)
	}

	return validated, nil
}

func validateSessionIdentity(cfg Config) error {
	if cfg.LocalASN == 0 {
		return errMissingLocalASN
	}

	if cfg.RemoteASN == 0 {
		return errMissingRemoteASN
	}

	return nil
}

func validateSessionTransport(cfg Config) error {
	if !cfg.PeerAddress.IsValid() || cfg.PeerAddress.IsUnspecified() {
		slog.Warn("invalid BGP peer address", "peer", cfg.PeerAddress, "err", errInvalidPeerAddress)

		return fmt.Errorf("%w: %s", errInvalidPeerAddress, cfg.PeerAddress)
	}

	if cfg.PeerPort == 0 {
		return errMissingPeerPort
	}

	if cfg.LocalAddress.IsValid() && cfg.LocalAddress.Is4() != cfg.PeerAddress.Is4() {
		slog.Warn(
			"BGP local and peer address family mismatch",
			"local",
			cfg.LocalAddress,
			"peer",
			cfg.PeerAddress,
			"err",
			errAddressFamilyMismatch,
		)

		return fmt.Errorf(
			"%w: local %s, peer %s",
			errAddressFamilyMismatch,
			cfg.LocalAddress,
			cfg.PeerAddress,
		)
	}

	if err := validateSessionTimers(cfg); err != nil {
		return err
	}

	return validateSessionTables(cfg)
}

func validateSessionTimers(cfg Config) error {
	if cfg.KeepaliveSeconds == 0 {
		return errMissingKeepalive
	}

	if cfg.HoldSeconds < MinHoldSeconds || cfg.HoldSeconds > maxHoldSeconds {
		slog.Warn(
			"BGP hold timer out of range",
			"hold_seconds",
			cfg.HoldSeconds,
			"err",
			errHoldTimerRange,
		)

		return fmt.Errorf(
			"hold timer %d %w %d to %d",
			cfg.HoldSeconds,
			errHoldTimerRange,
			MinHoldSeconds,
			maxHoldSeconds,
		)
	}

	if cfg.KeepaliveSeconds >= cfg.HoldSeconds {
		slog.Warn(
			"BGP keepalive exceeds hold timer",
			"keepalive_seconds",
			cfg.KeepaliveSeconds,
			"hold_seconds",
			cfg.HoldSeconds,
			"err",
			errKeepaliveExceedsHold,
		)

		return fmt.Errorf(
			"%w: keepalive %d, hold %d",
			errKeepaliveExceedsHold,
			cfg.KeepaliveSeconds,
			cfg.HoldSeconds,
		)
	}

	if cfg.ConnectRetrySeconds != 0 && cfg.ConnectRetrySeconds < MinConnectRetrySeconds {
		slog.Warn(
			"BGP connect retry timer too short",
			"connect_retry_seconds",
			cfg.ConnectRetrySeconds,
			"err",
			errConnectRetryTooShort,
		)

		return fmt.Errorf(
			"%w: %d (minimum %d)",
			errConnectRetryTooShort,
			cfg.ConnectRetrySeconds,
			MinConnectRetrySeconds,
		)
	}

	if cfg.GracefulRestartSeconds > MaxGracefulRestartSeconds {
		slog.Warn(
			"BGP graceful restart time exceeds maximum",
			"graceful_restart_seconds",
			cfg.GracefulRestartSeconds,
			"err",
			errGracefulRestartTooBig,
		)

		return fmt.Errorf(
			"%w: %d (maximum %d)",
			errGracefulRestartTooBig,
			cfg.GracefulRestartSeconds,
			MaxGracefulRestartSeconds,
		)
	}

	return nil
}

func validateSessionTables(cfg Config) error {
	if len(cfg.Tables) > 0 && cfg.Interface == "" {
		return errMissingInterface
	}

	if len(cfg.Tables) > 0 && (cfg.RouteMetric == 0 || cfg.RouteMetric == KernelDefaultIPv6Metric) {
		slog.Warn(
			"BGP route metric collides with kernel default",
			"route_metric",
			cfg.RouteMetric,
			"err",
			errRouteMetricCollision,
		)

		return fmt.Errorf(
			"route metric %d %w %d",
			cfg.RouteMetric,
			errRouteMetricCollision,
			KernelDefaultIPv6Metric,
		)
	}

	for _, tableID := range cfg.Tables {
		if tableID <= 0 {
			slog.Warn(
				"invalid BGP kernel table ID",
				"table_id",
				tableID,
				"err",
				errInvalidKernelTable,
			)

			return fmt.Errorf("%w: %d", errInvalidKernelTable, tableID)
		}
	}

	return nil
}

func validIPv6Prefix(prefix netip.Prefix) bool {
	return prefix.IsValid() && prefix.Addr().Is6() && !prefix.Addr().Is4In6()
}

func validatedImportRules(rules []ImportRule) ([]ImportRule, error) {
	validated := make([]ImportRule, 0, len(rules))
	for _, rule := range rules {
		if !validIPv6Prefix(rule.Prefix) {
			slog.Warn(
				"BGP import prefix is not IPv6",
				"prefix",
				rule.Prefix,
				"err",
				errImportPrefixNotIPv6,
			)

			return nil, fmt.Errorf("%w: %s", errImportPrefixNotIPv6, rule.Prefix)
		}

		bits := rule.Prefix.Bits()
		if int(rule.MinLength) < bits || rule.MaxLength < rule.MinLength ||
			rule.MaxLength > maxIPv6PrefixLength {
			slog.Warn(
				"BGP import prefix length bounds invalid",
				"prefix",
				rule.Prefix,
				"min_length",
				rule.MinLength,
				"max_length",
				rule.MaxLength,
				"err",
				errImportLengthBounds,
			)

			return nil, fmt.Errorf(
				"%w: %s (%d to %d)",
				errImportLengthBounds,
				rule.Prefix,
				rule.MinLength,
				rule.MaxLength,
			)
		}

		rule.Prefix = rule.Prefix.Masked()
		validated = append(validated, rule)
	}

	return validated, nil
}

func validatedExportRules(rules []ExportRule, internal bool) ([]ExportRule, error) {
	validated := make([]ExportRule, 0, len(rules))

	seen := make(map[netip.Prefix]struct{}, len(rules))
	for _, rule := range rules {
		if !validIPv6Prefix(rule.Prefix) {
			slog.Warn(
				"BGP export prefix is not IPv6",
				"prefix",
				rule.Prefix,
				"err",
				errExportPrefixNotIPv6,
			)

			return nil, fmt.Errorf("%w: %s", errExportPrefixNotIPv6, rule.Prefix)
		}

		rule.Prefix = rule.Prefix.Masked()
		if _, duplicate := seen[rule.Prefix]; duplicate {
			slog.Warn(
				"duplicate BGP export prefix",
				"prefix",
				rule.Prefix,
				"err",
				errDuplicateExportPrefix,
			)

			return nil, fmt.Errorf("%w: %s", errDuplicateExportPrefix, rule.Prefix)
		}

		seen[rule.Prefix] = struct{}{}
		if rule.Mode != ExportAlways && rule.Mode != ExportBackup {
			slog.Warn("invalid BGP export mode", "prefix", rule.Prefix, "err", errInvalidExportMode)

			return nil, fmt.Errorf("%w: %s", errInvalidExportMode, rule.Prefix)
		}

		if !rule.NextHop.Is6() || rule.NextHop.Is4In6() || rule.NextHop.IsUnspecified() {
			slog.Warn(
				"BGP export next hop is not IPv6",
				"prefix",
				rule.Prefix,
				"next_hop",
				rule.NextHop,
				"err",
				errExportNextHopNotIPv6,
			)

			return nil, fmt.Errorf(
				"%w: prefix %s next hop %s",
				errExportNextHopNotIPv6,
				rule.Prefix,
				rule.NextHop,
			)
		}

		if internal && rule.PrependCount > 0 {
			slog.Warn(
				"iBGP export rule cannot prepend local ASN",
				"prefix",
				rule.Prefix,
				"err",
				errIBGPPrepend,
			)

			return nil, fmt.Errorf("%w: %s", errIBGPPrepend, rule.Prefix)
		}

		rule.Communities = append([]Community(nil), rule.Communities...)
		rule.LargeCommunities = append([]LargeCommunity(nil), rule.LargeCommunities...)
		validated = append(validated, rule)
	}

	return validated, nil
}
