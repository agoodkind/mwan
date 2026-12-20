// Package bgpsession defines the configuration of one external BGP session without importing a BGP implementation.
package bgpsession

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"goodkind.io/mwan/gateway/internal/bfd"
)

// ExportMode selects the condition under which a session originates an export prefix, and validation rejects the zero value.
type ExportMode uint8

const (
	// ExportAlways originates the prefix whenever the session is eligible.
	ExportAlways ExportMode = iota + 1
	// ExportBackup originates the prefix only while the session is eligible and the backup path is active.
	ExportBackup
)

const (
	// MinHoldSeconds is the shortest nonzero BGP hold time.
	MinHoldSeconds = 3
	// MinConnectRetrySeconds is the shortest wait between connection attempts that the embedded speaker applies.
	MinConnectRetrySeconds = 2
	// MaxGracefulRestartSeconds is the largest value of the 12-bit restart time field in the RFC 4724 capability.
	MaxGracefulRestartSeconds = 4095
	// KernelDefaultIPv6Metric is the metric Linux assigns to an IPv6 route installed with metric 0.
	KernelDefaultIPv6Metric = 1024

	maxIPv6PrefixLength = 128
	maxHoldSeconds      = 65535

	exportAlwaysText     = "always"
	exportBackupText     = "backup"
	communityFormat      = "%d:%d"
	largeCommunityFormat = "%d:%d:%d"
)

// String returns the configuration text of the mode, and an invalid mode returns the empty string.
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

// ParseExportMode converts configuration text to a mode.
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
	// FamilyIPv6Unicast selects the ipv6-unicast YANG value, the only supported session family.
	FamilyIPv6Unicast Family = iota + 1
)

const familyIPv6UnicastText = "ipv6-unicast"

// String returns the family's YANG enum text or an empty string for an unsupported value.
func (f Family) String() string {
	if f == FamilyIPv6Unicast {
		return familyIPv6UnicastText
	}

	return ""
}

// ParseFamily accepts the YANG enum values for the bgp-session family leaf-list and returns false
// for other text.
func ParseFamily(text string) (Family, bool) {
	if text == familyIPv6UnicastText {
		return FamilyIPv6Unicast, true
	}

	return 0, false
}

// ValidateRouterID requires an IPv4 address other than 0.0.0.0.
// Validated does not check the router ID because configuration supplies it separately from the
// network document.
func ValidateRouterID(routerID netip.Addr) error {
	if !routerID.Is4() || routerID.IsUnspecified() {
		return fmt.Errorf("router ID %s is not a usable IPv4 address", routerID)
	}

	return nil
}

// Community is one standard BGP community in ASN:value form.
type Community struct {
	ASN   uint16
	Value uint16
}

// String returns the community in ASN:value form.
func (c Community) String() string {
	return fmt.Sprintf(communityFormat, c.ASN, c.Value)
}

// ParseCommunity accepts only the canonical ASN:value text.
func ParseCommunity(text string) (Community, bool) {
	var community Community
	_, err := fmt.Sscanf(text, communityFormat, &community.ASN, &community.Value)

	return community, err == nil && community.String() == text
}

// LargeCommunity is one large BGP community in global-administrator:local-data-1:local-data-2 form.
type LargeCommunity struct {
	GlobalAdmin uint32
	LocalData1  uint32
	LocalData2  uint32
}

// String returns the community as three decimal numbers separated by colons.
func (c LargeCommunity) String() string {
	return fmt.Sprintf(largeCommunityFormat, c.GlobalAdmin, c.LocalData1, c.LocalData2)
}

// ParseLargeCommunity accepts only the canonical text of three decimal numbers separated by colons.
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

// ImportRule accepts learned IPv6 prefixes inside Prefix with a prefix length between MinLength and MaxLength inclusive.
type ImportRule struct {
	Prefix    netip.Prefix
	MinLength uint8
	MaxLength uint8
}

// ExportRule configures a session to originate one IPv6 prefix, and the session sends LocalPreference only on an iBGP session.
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

// Config configures one external BGP session, where equal ASNs select iBGP and empty Tables disable kernel route installation.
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
	// ConnectRetrySeconds is the wait between connection attempts, and zero selects the speaker default.
	ConnectRetrySeconds uint32
	// GracefulRestartSeconds is the RFC 4724 restart time that the session advertises, and zero disables graceful restart.
	GracefulRestartSeconds uint32
	BFD                    *BFD
	Import                 []ImportRule
	Export                 []ExportRule
	Tables                 []int
	RouteMetric            uint32
}

// Internal reports whether the local and remote ASNs select an iBGP session.
func (c Config) Internal() bool {
	return c.LocalASN == c.RemoteASN
}

// Validated returns a copy of cfg with separate slices and masked prefixes.
func Validated(cfg Config) (Config, error) {
	var none Config
	if cfg.Name == "" {
		return none, errors.New("name is required")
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
		return nil, errors.New("at least one address family is required")
	}

	validated := make([]Family, 0, len(families))
	for _, family := range families {
		if family.String() == "" {
			return nil, fmt.Errorf("address family %d is not supported", family)
		}

		if slices.Contains(validated, family) {
			return nil, fmt.Errorf("address family %s appears more than once", family)
		}

		validated = append(validated, family)
	}

	return validated, nil
}

func validateSessionIdentity(cfg Config) error {
	if cfg.LocalASN == 0 {
		return errors.New("local ASN is required")
	}

	if cfg.RemoteASN == 0 {
		return errors.New("remote ASN is required")
	}

	return nil
}

func validateSessionTransport(cfg Config) error {
	if !cfg.PeerAddress.IsValid() || cfg.PeerAddress.IsUnspecified() {
		return fmt.Errorf("peer address %s is not a usable address", cfg.PeerAddress)
	}

	if cfg.PeerPort == 0 {
		return errors.New("peer port is required")
	}

	if cfg.LocalAddress.IsValid() && cfg.LocalAddress.Is4() != cfg.PeerAddress.Is4() {
		return fmt.Errorf(
			"local address %s and peer address %s use different address families",
			cfg.LocalAddress,
			cfg.PeerAddress,
		)
	}

	if cfg.KeepaliveSeconds == 0 {
		return errors.New("keepalive timer is required")
	}

	if cfg.HoldSeconds < MinHoldSeconds || cfg.HoldSeconds > maxHoldSeconds {
		return fmt.Errorf(
			"hold timer %d is outside the range %d to %d",
			cfg.HoldSeconds,
			MinHoldSeconds,
			maxHoldSeconds,
		)
	}

	if cfg.KeepaliveSeconds >= cfg.HoldSeconds {
		return fmt.Errorf(
			"keepalive timer %d must be shorter than hold timer %d",
			cfg.KeepaliveSeconds,
			cfg.HoldSeconds,
		)
	}

	if cfg.ConnectRetrySeconds != 0 && cfg.ConnectRetrySeconds < MinConnectRetrySeconds {
		return fmt.Errorf(
			"connect retry timer %d must be at least %d",
			cfg.ConnectRetrySeconds,
			MinConnectRetrySeconds,
		)
	}

	if cfg.GracefulRestartSeconds > MaxGracefulRestartSeconds {
		return fmt.Errorf(
			"graceful restart time %d must be at most %d",
			cfg.GracefulRestartSeconds,
			MaxGracefulRestartSeconds,
		)
	}

	if len(cfg.Tables) > 0 && cfg.Interface == "" {
		return errors.New("interface is required when kernel tables are configured")
	}

	if len(cfg.Tables) > 0 && (cfg.RouteMetric == 0 || cfg.RouteMetric == KernelDefaultIPv6Metric) {
		return fmt.Errorf(
			"route metric %d collides with the kernel default metric %d",
			cfg.RouteMetric,
			KernelDefaultIPv6Metric,
		)
	}

	for _, tableID := range cfg.Tables {
		if tableID <= 0 {
			return fmt.Errorf("kernel table %d is not a valid table ID", tableID)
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
			return nil, fmt.Errorf("import prefix %s is not an IPv6 prefix", rule.Prefix)
		}

		bits := rule.Prefix.Bits()
		if int(rule.MinLength) < bits || rule.MaxLength < rule.MinLength ||
			rule.MaxLength > maxIPv6PrefixLength {
			return nil, fmt.Errorf(
				"import prefix %s has inconsistent length bounds %d to %d",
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
			return nil, fmt.Errorf("export prefix %s is not an IPv6 prefix", rule.Prefix)
		}

		rule.Prefix = rule.Prefix.Masked()
		if _, duplicate := seen[rule.Prefix]; duplicate {
			return nil, fmt.Errorf("export prefix %s is configured more than once", rule.Prefix)
		}

		seen[rule.Prefix] = struct{}{}
		if rule.Mode != ExportAlways && rule.Mode != ExportBackup {
			return nil, fmt.Errorf("export prefix %s has no valid export mode", rule.Prefix)
		}

		if !rule.NextHop.Is6() || rule.NextHop.Is4In6() || rule.NextHop.IsUnspecified() {
			return nil, fmt.Errorf(
				"export prefix %s next hop %s is not an IPv6 address",
				rule.Prefix,
				rule.NextHop,
			)
		}

		if internal && rule.PrependCount > 0 {
			return nil, fmt.Errorf(
				"export prefix %s prepends the local ASN on an iBGP session",
				rule.Prefix,
			)
		}

		rule.Communities = append([]Community(nil), rule.Communities...)
		rule.LargeCommunities = append([]LargeCommunity(nil), rule.LargeCommunities...)
		validated = append(validated, rule)
	}

	return validated, nil
}
