// Package config defines the mwan TOML configuration schema and loads it.
// Load applies the built-in defaults, reads the file, overlays the secrets
// from the environment, and checks the dynamic BGP settings. Every other
// section is validated by the subsystem that reads it, at the point it is
// used.
//
// WANCONFIG supplies the OVS dataplane selection to the daemon controller.
// TOML supplies application settings and does not set that selection.
package config

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/BurntSushi/toml"

	"goodkind.io/mwan/daemon/connectionid"
	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/notify"
)

const (
	maxNetworkdTimeoutSeconds  = int64(1<<63-1) / int64(time.Second)
	defaultGracefulRestartTime = 30
)

var (
	errNetworkdTimeoutPositive = errors.New(
		"[daemon] networkd_timeout_seconds must be greater than zero",
	)
	errNetworkdTimeoutExceeded  = errors.New("[daemon] networkd_timeout_seconds must not exceed")
	errMissingLearnedRouteIface = errors.New(
		"[bgp] learned_route_iface is required when dynamic_neighbors is configured",
	)
	errInvalidDynamicNeighborCIDR = errors.New(
		"[bgp] dynamic_neighbors entry must be a CIDR prefix",
	)
	errDefaultRouteDynamicNeighbor = errors.New(
		"[bgp] dynamic_neighbors entry must not be a default route",
	)
)

// EmailConfig is the email notification settings type.
type EmailConfig = notify.EmailConfig

// NotifySection configures repeat cadence for each alert kind.
type NotifySection struct {
	RepeatEvery string            `toml:"repeat_every"`
	PerKind     map[string]string `toml:"per_kind"`
}

// DaemonAlertsSection configures the default repeat cadence for controller
// alerts and optional per-module duration overrides in [daemon.alerts].
type DaemonAlertsSection struct {
	RepeatEvery string            `toml:"repeat_every"`
	PerModule   map[string]string `toml:"per_module"`
}

// BGPSection stores embedded GoBGP speaker configuration.
type BGPSection struct {
	Enabled  bool   `toml:"enabled"`
	ASN      uint32 `toml:"asn"`
	RouterID string `toml:"router_id"`
	// The IPv6 next hop defaults to RouterID when this value is empty.
	NextHopV6         string             `toml:"next_hop_v6"`
	KeepaliveSeconds  uint32             `toml:"keepalive_seconds"`
	HoldSeconds       uint32             `toml:"hold_seconds"`
	ListenPort        int32              `toml:"listen_port"`
	Neighbors         []BGPNeighbor      `toml:"neighbors"`
	NeighborsV6       []BGPNeighbor      `toml:"neighbors_v6"`
	DynamicNeighbors  []string           `toml:"dynamic_neighbors"`
	LearnedRouteIface string             `toml:"learned_route_iface"`
	Announce          BGPAnnounce        `toml:"announce"`
	GracefulRestart   BGPGracefulRestart `toml:"graceful_restart"`
}

// BGPGracefulRestart configures Graceful Restart (RFC 4724) for the embedded
// GoBGP speaker in mwan-daemon. Because the interface controller and internal
// BGP speaker run in one process, operators must configure BFD and BGP
// Graceful Restart on internal BGP peers so clean restarts retain routes and
// sudden crashes or host freezes fail over promptly.
//
// When Enabled is true, GoBGP advertises RestartTime in seconds to internal
// peers. With NotificationEnabled, Graceful Restart also applies when a BGP
// Notification resets a session (RFC 8538).
type BGPGracefulRestart struct {
	Enabled             bool   `toml:"enabled"`
	RestartTime         uint32 `toml:"restart_time"`
	NotificationEnabled bool   `toml:"notification_enabled"`
}

// BGPNeighbor identifies a single BGP peer.
type BGPNeighbor struct {
	Address string `toml:"address"`
}

// BGPAnnounce specifies prefixes to originate via BGP.
type BGPAnnounce struct {
	IPv4 []string `toml:"ipv4"`
	IPv6 []string `toml:"ipv6"`
}

// APISection stores the daemon's gRPC listener addresses and logging settings
// from the [api] TOML table.
type APISection struct {
	SocketPath string `toml:"socket_path"`
	TCPAddr    string `toml:"tcp_addr"`
	LogFile    string `toml:"log_file"`
	Debug      bool   `toml:"debug"`
}

// Config is the single TOML configuration for the mwan daemon.
// Default path: /etc/mwan/config.toml; override via --config or MWAN_CONFIG.
type Config struct {
	Path     string      `toml:"-"`
	Hostname string      `toml:"hostname"`
	Email    EmailConfig `toml:"email"`

	API       APISection       `toml:"api"`
	BGP       BGPSection       `toml:"bgp"`
	Daemon    DaemonSection    `toml:"daemon"`
	Notify    NotifySection    `toml:"notify"`
	Wanconfig WanconfigSection `toml:"wanconfig"`
}

// WanconfigSection controls whether the daemon publishes its loaded gateway
// configuration to sysrepo for RESTCONF readers. A publish failure does not
// stop gateway operation.
type WanconfigSection struct {
	Publish bool `toml:"publish"`
}

// DaemonSection stores the controller's role-pluggable configuration and
// network.json-derived runtime fields under the [daemon] TOML table.
// Each role selects a module list in internal/controller/roles.go, and the
// module config schema is modeled in DaemonModulesSection.
type DaemonSection struct {
	OVSDataplane           bool            `toml:"-"`
	Firewall               firewall.Config `toml:"-"`
	Role                   string          `toml:"role"`
	ReconcileInterval      string          `toml:"reconcile_interval"`
	NetworkdTimeoutSeconds int             `toml:"networkd_timeout_seconds"`
	LeaseDirectory         string          `toml:"lease_directory"`
	LogFile                string          `toml:"log_file"`
	JSONLogFile            string          `toml:"json_log_file"`
	Debug                  bool            `toml:"debug"`
	// HashMode and ReservedTables come from network.json's steering group
	// beside the WAN map. The same skip tag keeps a stale config.toml key
	// out of them. HashMode decides how the steering module assigns a new
	// connection; ReservedTables is the set no provider may route into.
	HashMode              string                       `toml:"-"`
	ReservedTables        []int                        `toml:"-"`
	Modules               DaemonModulesSection         `toml:"modules"`
	Alerts                DaemonAlertsSection          `toml:"alerts"`
	WAN                   map[string]DaemonWANEntry    `toml:"-"`
	ConnectionIDs         map[string]connectionid.ID   `toml:"-"`
	ExplicitConnectionIDs map[string]connectionid.ID   `toml:"-"`
	Connections           []interfaceintent.Connection `toml:"-"`
}

// NetworkdTimeout converts NetworkdTimeoutSeconds into a [time.Duration] for
// controller startup and link-readiness waits against systemd-networkd.
//
// The value is validated to be positive and within int64 duration bounds by
// loadConfig; multiplying by [time.Second] yields the exact deadline passed
// to [context.WithTimeout] without side effects.
//
// Example:
//
//	Input:  NetworkdTimeoutSeconds set to 60 in /etc/mwan/config.toml
//	Output: 60s [time.Duration] deadline for systemd-networkd readiness.
func (section DaemonSection) NetworkdTimeout() time.Duration {
	return time.Duration(section.NetworkdTimeoutSeconds) * time.Second
}

func defaultConfig() Config {
	return defaultConfigBase()
}

func defaultConfigBase() Config {
	var cfg Config
	cfg.Email.MinLevel = "ERROR"
	cfg.Email.Cooldown = "5m"
	cfg.Daemon.NetworkdTimeoutSeconds = 60
	cfg.API = APISection{
		SocketPath: "/run/mwan-daemon.sock",
		TCPAddr:    "[::]:50052",
		LogFile:    "",
		Debug:      false,
	}
	cfg.BGP.GracefulRestart = BGPGracefulRestart{
		Enabled:             true,
		RestartTime:         defaultGracefulRestartTime,
		NotificationEnabled: true,
	}

	return cfg
}

// LoadPath resolves the config file path, reads
// TOML, overlays secrets, and validates settings.
//
// Callstack: start > run > [config] > daemon
//
// Called by:
//
//	runFromCLI (run_command.go)
//	check commands (checks)
//
// Calls:
//   - loadConfig (config.go)
//
// What it does:
//  1. Falls back to MWAN_CONFIG, then
//     /etc/mwan/config.toml when path is empty.
//  2. Parses TOML, overlays SMTP2GO_API_KEY, and
//     checks timeout, health, and BGP fields.
//
// Example:
//
//	Passing an empty path with MWAN_CONFIG unset
//	loads and validates /etc/mwan/config.toml.
func LoadPath(path string) (*Config, error) {
	if path == "" {
		path = os.Getenv("MWAN_CONFIG")
		if path == "" {
			path = "/etc/mwan/config.toml"
		}
	}

	return loadConfig(path)
}

// loadConfig reads one TOML file safely from the
// root filesystem, overlays secrets, and validates
// startup settings.
//
// Callstack: start > run > [config] > daemon
//
// Called by:
//
//	LoadPath (config.go)
//
// Calls:
//   - defaultConfig (config.go)
//   - toml.Unmarshal (in toml)
//   - validateBGPDynamicConfig (config.go)
//
// What it does:
//  1. Resolves symlinks and reads the TOML file
//     through [os.OpenRoot].
//  2. Unmarshals over built-in defaults and
//     overlays SMTP2GO_API_KEY from the env.
//  3. Validates networkd timeout, health max
//     state age, and dynamic BGP prefixes.
func loadConfig(path string) (*Config, error) {
	// The unit file and command line can select any configuration path.
	path = filepath.Clean(path)

	absPath, err := filepath.Abs(path)
	if err != nil {
		slog.Error("resolve config path failed", "path", path, "error", err)

		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	absPath, err = filepath.EvalSymlinks(absPath)
	if err != nil {
		slog.Error("resolve config path failed", "path", path, "error", err)

		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	root, err := os.OpenRoot(string(filepath.Separator))
	if err != nil {
		slog.Error("open filesystem root failed", "error", err)

		return nil, fmt.Errorf("read config %s: %w", path, err)
	}
	defer root.Close()

	relativePath, err := filepath.Rel(string(filepath.Separator), absPath)
	if err != nil {
		slog.Error("resolve config path failed", "path", path, "error", err)

		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	data, err := root.ReadFile(relativePath)
	if err != nil {
		slog.Error("read config failed", "path", path, "error", err)

		return nil, fmt.Errorf("read config %s: %w", path, err)
	}

	cfg := defaultConfig()
	cfg.Path = path
	if err := toml.Unmarshal(data, &cfg); err != nil {
		slog.Error("parse config failed", "path", path, "error", err)

		return nil, fmt.Errorf("parse config %s: %w", path, err)
	}

	if value := strings.TrimSpace(os.Getenv("SMTP2GO_API_KEY")); value != "" {
		cfg.Email.SMTP2GOAPIKey = value
	}

	if cfg.Daemon.NetworkdTimeoutSeconds <= 0 {
		return nil, errNetworkdTimeoutPositive
	}

	if int64(cfg.Daemon.NetworkdTimeoutSeconds) > maxNetworkdTimeoutSeconds {
		return nil, fmt.Errorf("%w %d", errNetworkdTimeoutExceeded, maxNetworkdTimeoutSeconds)
	}

	if cfg.Daemon.Modules.Health != nil {
		if _, _, err := cfg.Daemon.Modules.Health.ParseMaxStateAge(); err != nil {
			slog.Error("validate health max state age failed", "error", err)

			return nil, fmt.Errorf("validate [daemon.modules.health]: %w", err)
		}
	}

	if err := validateBGPDynamicConfig(&cfg.BGP); err != nil {
		slog.Error("validate BGP dynamic configuration failed", "error", err)

		return nil, fmt.Errorf("validate BGP dynamic configuration: %w", err)
	}

	return &cfg, nil
}

// validateBGPDynamicConfig checks the dynamic-neighbor settings. Load runs it
// on every start. A gateway with a malformed dynamic_neighbors prefix
// refuses to come up instead of accepting a configuration with no peers.
func validateBGPDynamicConfig(b *BGPSection) error {
	if err := validateBGPDynamicNeighbors(b.DynamicNeighbors); err != nil {
		return err
	}

	if len(b.DynamicNeighbors) > 0 && b.LearnedRouteIface == "" {
		return errMissingLearnedRouteIface
	}

	return nil
}

func validateBGPDynamicNeighbors(prefixes []string) error {
	for index, prefixText := range prefixes {
		prefix, err := netip.ParsePrefix(prefixText)
		if err != nil {
			slog.Warn(
				"invalid dynamic BGP neighbor CIDR",
				"index",
				index,
				"prefix",
				prefixText,
				"err",
				err,
			)

			return fmt.Errorf(
				"%w: index %d %q: %w",
				errInvalidDynamicNeighborCIDR,
				index,
				prefixText,
				err,
			)
		}

		if prefix.Bits() == 0 {
			slog.Warn(
				"dynamic BGP neighbor rejects default route",
				"index",
				index,
				"prefix",
				prefixText,
				"err",
				errDefaultRouteDynamicNeighbor,
			)

			return fmt.Errorf("%w: index %d %q", errDefaultRouteDynamicNeighbor, index, prefixText)
		}
	}

	return nil
}
