package lab

// Strict lab.json loader and validator for the real gateway and load host
// topology used by mwan-fieldtest.
//
// Example:
//
//	{"gateway": {"grpc_address": "192.0.2.1:50051"}} fails validation when
//	network_config_sha256, management_interface, or probe.translated_ipv6
//	is missing.

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"slices"
	"strings"
)

const sha256HexLength = 64

var (
	// ErrInvalidConfig reports a missing or invalid
	// setting in lab.json.
	ErrInvalidConfig = errors.New("invalid lab configuration")
	// ErrManagementPortConflict reports that the
	// gRPC management interface overlaps a packet port.
	ErrManagementPortConflict = errors.New("management interface overlaps test packet port")
)

// Config holds the complete real-gateway and load-host
// parameters read from lab.json.
type Config struct {
	Gateway  GatewayConfig  `json:"gateway"`
	LoadHost LoadHostConfig `json:"load_host"`
}

// GatewayConfig describes the gateway under test, its
// gRPC control endpoint, optional SSH host, expected
// network.json hash, translated IPv4 address, declared
// capabilities, and physical port speeds.
type GatewayConfig struct {
	GRPCAddress            string       `json:"grpc_address"`
	SSHHost                string       `json:"ssh_host,omitempty"`
	ManagementInterface    string       `json:"management_interface"`
	NetworkConfigSHA256    string       `json:"network_config_sha256"`
	ExpectedTranslatedIPv4 string       `json:"expected_translated_ipv4"`
	Capabilities           []Capability `json:"capabilities"`
	Ports                  []PortSpec   `json:"ports"`
}

// PortSpec records one physical port name and its
// expected link speed in megabits per second.
type PortSpec struct {
	Name      string `json:"name"`
	SpeedMbps int    `json:"speed_mbps"`
}

// LoadHostConfig describes the namespaces, physical
// ports, addresses, and test route on the load host.
type LoadHostConfig struct {
	Probe     NamespacePort `json:"probe"`
	ISP       NamespacePort `json:"isp"`
	TestRoute RouteSpec     `json:"test_route"`
}

// NamespacePort defines one isolated Linux network
// namespace and its bound packet interface on the load
// host.
type NamespacePort struct {
	Namespace      string `json:"namespace"`
	Interface      string `json:"interface"`
	SpeedMbps      int    `json:"speed_mbps"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	TranslatedIPv6 string `json:"translated_ipv6,omitempty"`
}

// RouteSpec defines the test route monitored by the
// route watcher and exercised during pre-test checks.
type RouteSpec struct {
	Namespace string `json:"namespace"`
	Prefix    string `json:"prefix"`
	Gateway   string `json:"gateway"`
	Interface string `json:"interface"`
}

// HasCapability reports whether the gateway declares
// the requested generic capability in lab.json.
//
// Callstack: harness > [lab]
//
// Called by:
//
//	MissingTestCapability (harness/harness.go)
//
// What it does:
//  1. Checks whether capability is in Capabilities.
//
// Example:
//
//	When Capabilities contains OpenFlowDataplane only,
//	HasCapability(HardwareOffload) returns false.
func (cfg GatewayConfig) HasCapability(capability Capability) bool {
	return slices.Contains(cfg.Capabilities, capability)
}

// ResolvedSSHHost returns SSHHost when set, or the
// host portion of GRPCAddress otherwise.
//
// Callstack: tests > [lab]
//
// Called by:
//
//	restartMwanOverSSH (tests/changes.go)
//
// What it does:
//  1. Returns trimmed SSHHost if non-empty.
//  2. Otherwise extracts the host from GRPCAddress.
//
// Example:
//
//	GRPCAddress "192.0.2.10:50051" with empty SSHHost
//	returns "192.0.2.10".
func (cfg GatewayConfig) ResolvedSSHHost() string {
	if trimmed := strings.TrimSpace(cfg.SSHHost); trimmed != "" {
		return trimmed
	}

	host, _, err := net.SplitHostPort(strings.TrimSpace(cfg.GRPCAddress))
	if err != nil {
		return ""
	}

	return host
}

// Load reads path from disk and validates it strictly
// as a lab.json configuration document.
//
// Callstack: cli > [lab]
//
// Called by:
//
//	newRunCommand (commands.go)
//	newProveCommand (commands.go)
//	newRestoreCommand (commands.go)
//
// Calls:
//   - Decode (config.go)
//
// What it does:
//  1. Reads path from disk and logs any read error.
//  2. Decodes and strictly validates the JSON bytes.
//
// Example:
//
//	Input:  "/etc/mwan/lab.json"
//	Output: validated Config struct or ErrInvalidConfig
func Load(path string) (Config, error) {
	if strings.TrimSpace(path) == "" {
		slog.Error("lab config path is empty", "err", ErrInvalidConfig)

		return Config{}, fmt.Errorf("%w: empty config path", ErrInvalidConfig)
	}

	data, err := os.ReadFile(path)
	if err != nil {
		slog.Error("read lab config failed", "path", path, "err", err)

		return Config{}, fmt.Errorf("read lab config %s: %w", path, err)
	}

	cfg, err := Decode(data)
	if err != nil {
		slog.Error("parse lab config failed", "path", path, "err", err)

		return Config{}, fmt.Errorf("parse lab config %s: %w", path, err)
	}

	return cfg, nil
}

// Decode parses JSON bytes with unknown fields rejected
// and runs full structural validation.
//
// Callstack: lab > [Decode]
//
// Called by:
//
//	Load (config.go)
//	unit tests (config_test.go)
//
// Calls:
//   - Config.Validate (config.go)
//
// What it does:
//  1. Decodes a single JSON object while rejecting
//     unknown fields or trailing JSON tokens.
//  2. Runs Validate to enforce all required fields.
//
// Example:
//
//	Input:  {"gateway": {}, "unknown": true}
//	Output: ErrInvalidConfig (unknown field)
func Decode(data []byte) (Config, error) {
	decoder := json.NewDecoder(bytes.NewReader(data))
	decoder.DisallowUnknownFields()

	var cfg Config
	if err := decoder.Decode(&cfg); err != nil {
		slog.Error("decode lab config JSON failed", "err", err)

		return Config{}, fmt.Errorf("%w: %w", ErrInvalidConfig, err)
	}

	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		slog.Error("lab config contains trailing data", "err", ErrInvalidConfig)

		return Config{}, fmt.Errorf("%w: trailing data after JSON object", ErrInvalidConfig)
	}

	if err := cfg.Validate(); err != nil {
		return Config{}, err
	}

	return cfg, nil
}

// Validate checks every gateway and load-host field in
// Config before any network or gRPC operation starts.
//
// Callstack: lab > [Validate]
//
// Called by:
//
//	Decode (config.go)
//
// Calls:
//   - validateGateway (config.go)
//   - validateLoadHost (config.go)
//
// What it does:
//  1. Validates gateway gRPC address, management
//     interface, network.json SHA-256, capabilities,
//     and expected port speeds.
//  2. Validates probe and isp namespaces, packet
//     ports, addresses, exact RFC 6296 translated IPv6
//     address on probe, and test route.
//  3. Rejects overlap between the management
//     interface and either packet port.
//
// Example:
//
//	management_interface: "nic0", probe.interface: "nic0"
//	Output: ErrManagementPortConflict
func (cfg Config) Validate() error {
	if err := validateGateway(cfg.Gateway); err != nil {
		return err
	}

	if err := validateLoadHost(cfg.LoadHost); err != nil {
		return err
	}

	mgmt := strings.TrimSpace(cfg.Gateway.ManagementInterface)
	if mgmt == cfg.LoadHost.Probe.Interface || mgmt == cfg.LoadHost.ISP.Interface {
		slog.Error(
			"management interface matches test packet port",
			"management_interface",
			mgmt,
			"err",
			ErrManagementPortConflict,
		)

		return fmt.Errorf("%w: %s", ErrManagementPortConflict, mgmt)
	}

	return nil
}

func invalidConfigErr(detail string) error {
	slog.Error("invalid lab configuration", "detail", detail, "err", ErrInvalidConfig)

	return fmt.Errorf("%w: %s", ErrInvalidConfig, detail)
}

func validateGateway(gateway GatewayConfig) error {
	host, port, err := net.SplitHostPort(strings.TrimSpace(gateway.GRPCAddress))
	if err != nil || host == "" || port == "" {
		return invalidConfigErr("gateway.grpc_address must be host:port")
	}

	if strings.TrimSpace(gateway.ManagementInterface) == "" {
		return invalidConfigErr("gateway.management_interface is required")
	}

	if err := validateSHA256Hex(gateway.NetworkConfigSHA256); err != nil {
		return err
	}

	if err := validateAddr(
		"gateway.expected_translated_ipv4",
		gateway.ExpectedTranslatedIPv4,
		true,
	); err != nil {
		return err
	}

	seenCaps := make(map[Capability]struct{}, len(gateway.Capabilities))
	for _, rawCap := range gateway.Capabilities {
		parsed, parseErr := ParseCapability(string(rawCap))
		if parseErr != nil {
			return invalidConfigErr(parseErr.Error())
		}

		if _, dup := seenCaps[parsed]; dup {
			return invalidConfigErr(fmt.Sprintf("duplicate capability %q", parsed))
		}

		seenCaps[parsed] = struct{}{}
	}

	seenPorts := make(map[string]struct{}, len(gateway.Ports))
	for _, portSpec := range gateway.Ports {
		name := strings.TrimSpace(portSpec.Name)
		if name == "" {
			return invalidConfigErr("gateway port name is required")
		}

		if portSpec.SpeedMbps <= 0 {
			return invalidConfigErr(
				fmt.Sprintf("gateway port %s speed_mbps must be positive", name),
			)
		}

		if _, dup := seenPorts[name]; dup {
			return invalidConfigErr(fmt.Sprintf("duplicate gateway port %q", name))
		}

		seenPorts[name] = struct{}{}
	}

	return nil
}

func validateLoadHost(host LoadHostConfig) error {
	if err := validateNamespacePort("load_host.probe", host.Probe, true); err != nil {
		return err
	}

	if err := validateNamespacePort("load_host.isp", host.ISP, false); err != nil {
		return err
	}

	if host.Probe.Namespace == host.ISP.Namespace {
		return invalidConfigErr(
			fmt.Sprintf("probe and isp namespaces must differ (%s)", host.Probe.Namespace),
		)
	}

	if host.Probe.Interface == host.ISP.Interface {
		return invalidConfigErr(
			fmt.Sprintf("probe and isp interfaces must differ (%s)", host.Probe.Interface),
		)
	}

	return validateRouteSpec(host.TestRoute, host.Probe.Namespace, host.ISP.Namespace)
}

func validateNamespacePort(label string, port NamespacePort, requireTranslatedV6 bool) error {
	if strings.TrimSpace(port.Namespace) == "" {
		return invalidConfigErr(label + ".namespace is required")
	}

	if strings.TrimSpace(port.Interface) == "" {
		return invalidConfigErr(label + ".interface is required")
	}

	if port.SpeedMbps <= 0 {
		return invalidConfigErr(label + ".speed_mbps must be positive")
	}

	if err := validateAddr(label+".ipv4", port.IPv4, true); err != nil {
		return err
	}

	if err := validateAddr(label+".ipv6", port.IPv6, false); err != nil {
		return err
	}

	if requireTranslatedV6 && strings.TrimSpace(port.TranslatedIPv6) == "" {
		return invalidConfigErr(label + ".translated_ipv6 is required")
	}

	if strings.TrimSpace(port.TranslatedIPv6) != "" {
		if err := validateAddr(label+".translated_ipv6", port.TranslatedIPv6, false); err != nil {
			return err
		}
	}

	return nil
}

func validateRouteSpec(route RouteSpec, probeNS string, ispNS string) error {
	if route.Namespace != probeNS && route.Namespace != ispNS {
		return invalidConfigErr("load_host.test_route.namespace must match probe or isp namespace")
	}

	if _, err := netip.ParsePrefix(strings.TrimSpace(route.Prefix)); err != nil {
		return invalidConfigErr(fmt.Sprintf("load_host.test_route.prefix: %v", err))
	}

	if _, err := netip.ParseAddr(strings.TrimSpace(route.Gateway)); err != nil {
		return invalidConfigErr(fmt.Sprintf("load_host.test_route.gateway: %v", err))
	}

	if strings.TrimSpace(route.Interface) == "" {
		return invalidConfigErr("load_host.test_route.interface is required")
	}

	return nil
}

func validateAddr(field string, raw string, wantV4 bool) error {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	if err != nil {
		return invalidConfigErr(fmt.Sprintf("%s: %v", field, err))
	}

	if wantV4 && !addr.Is4() {
		return invalidConfigErr(field + " must be an IPv4 address")
	}

	if !wantV4 && !addr.Is6() {
		return invalidConfigErr(field + " must be an IPv6 address")
	}

	return nil
}

func validateSHA256Hex(raw string) error {
	trimmed := strings.TrimSpace(raw)
	if len(trimmed) != sha256HexLength {
		return invalidConfigErr(
			fmt.Sprintf("gateway.network_config_sha256 must be %d hex characters", sha256HexLength),
		)
	}

	if _, err := hex.DecodeString(trimmed); err != nil {
		return invalidConfigErr(fmt.Sprintf("gateway.network_config_sha256: %v", err))
	}

	return nil
}
