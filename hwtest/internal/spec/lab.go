package spec

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"strings"
)

var (
	errLabEmptyName    = errors.New("lab name is required")
	errLabMissingHost  = errors.New("host address and user are required")
	errLabMissingPort  = errors.New("port name and peer link are required")
	errLabInvalidAddr  = errors.New("host address must be a valid IP address")
	errLabMissingBase  = errors.New("baseline check list must not be empty")
	errLabDuplicateMAC = errors.New("duplicate expected port MAC address")
)

// Machine describes one remote Linux host used by the test harness.
type Machine struct {
	Name    string `json:"name"`
	Address string `json:"address"`
	User    string `json:"user"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
}

// PortLink describes one physical port and its connected peer port.
type PortLink struct {
	Name        string `json:"name"`
	Role        string `json:"role"`
	PeerPort    string `json:"peer_port"`
	ExpectedMAC string `json:"expected_mac,omitempty"`
}

// Lab defines the machines, physical ports, addresses, and expected
// baseline loaded from the private lab file.
type Lab struct {
	Name           string     `json:"name"`
	Peer           Machine    `json:"peer"`
	Card           Machine    `json:"card"`
	PeerPorts      []PortLink `json:"peer_ports"`
	CardPorts      []PortLink `json:"card_ports"`
	ControlAddress string     `json:"control_address,omitempty"`
	BaselineChecks []string   `json:"baseline_checks"`
}

// LoadLab reads, strictly decodes, validates, and hashes a lab JSON file.
//
// It rejects unknown JSON fields, missing host addresses, duplicate expected
// MAC addresses, and empty baseline check lists before any SSH session opens.
//
// Example:
//
//	{"name":"bf2-lab","peer":{"name":"peer","address":"192.0.2.10",
//	"user":"root","os":"linux","arch":"amd64"}} returns a validated Lab
//	and its lowercase SHA-256 hex digest.
func LoadLab(path string) (Lab, string, error) {
	var lab Lab
	hash, err := loadAndHash(
		path,
		"lab",
		func(decoder *json.Decoder) error { return decoder.Decode(&lab) },
		lab.Validate,
	)
	if err != nil {
		slog.Error("load lab failed", "path", path, "err", err)

		return Lab{}, "", err
	}

	return lab, hash, nil
}

// Validate checks that required machines, addresses, ports, and baseline
// checks are present and consistent.
//
// It verifies both remote hosts have parseable IP addresses, port lists are
// non-empty with unique expected MACs, and baseline checks are configured.
//
// Example:
//
//	A lab with an empty baseline_checks slice returns
//	"baseline check list must not be empty".
func (l *Lab) Validate() error {
	if strings.TrimSpace(l.Name) == "" {
		return errLabEmptyName
	}

	if err := validateMachine(l.Peer); err != nil {
		slog.Warn("invalid peer machine in lab", "err", err)

		return fmt.Errorf("peer: %w", err)
	}

	if err := validateMachine(l.Card); err != nil {
		slog.Warn("invalid card machine in lab", "err", err)

		return fmt.Errorf("card: %w", err)
	}

	if err := validatePorts(l.PeerPorts); err != nil {
		slog.Warn("invalid peer ports in lab", "err", err)

		return fmt.Errorf("peer_ports: %w", err)
	}

	if err := validatePorts(l.CardPorts); err != nil {
		slog.Warn("invalid card ports in lab", "err", err)

		return fmt.Errorf("card_ports: %w", err)
	}

	if len(l.BaselineChecks) == 0 {
		return errLabMissingBase
	}

	return nil
}

func validateMachine(machine Machine) error {
	if strings.TrimSpace(machine.Name) == "" ||
		strings.TrimSpace(machine.Address) == "" ||
		strings.TrimSpace(machine.User) == "" {
		return errLabMissingHost
	}

	if _, err := netip.ParseAddr(machine.Address); err != nil {
		slog.Warn("invalid machine address in lab", "address", machine.Address, "err", err)

		return fmt.Errorf("%w: %s", errLabInvalidAddr, machine.Address)
	}

	return nil
}

func validatePorts(ports []PortLink) error {
	if len(ports) == 0 {
		return errLabMissingPort
	}

	seenMAC := make(map[string]string, len(ports))
	for _, port := range ports {
		if strings.TrimSpace(port.Name) == "" || strings.TrimSpace(port.PeerPort) == "" {
			return errLabMissingPort
		}

		if port.ExpectedMAC == "" {
			continue
		}

		mac := strings.ToLower(port.ExpectedMAC)
		if prev, exists := seenMAC[mac]; exists {
			slog.Warn("duplicate MAC in lab ports", "mac", mac, "first", prev, "second", port.Name)

			return fmt.Errorf("%w: %s on %s and %s", errLabDuplicateMAC, mac, prev, port.Name)
		}

		seenMAC[mac] = port.Name
	}

	return nil
}
