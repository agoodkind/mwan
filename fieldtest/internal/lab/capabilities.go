// Package lab loads and strictly validates lab.json
// files and defines generic gateway capabilities used
// by mwan-fieldtest without vendor-specific names.
//
// Example:
//
//	A test that verifies OpenFlow rule retention sets
//	Requires to []lab.Capability{lab.OpenFlowDataplane}.
package lab

import (
	"errors"
	"fmt"
	"log/slog"
	"slices"
	"strings"
)

// ErrUnknownCapability reports a capability name that is
// not in the supported generic capability set.
var ErrUnknownCapability = errors.New("unknown gateway capability")

// Capability names one generic gateway feature that a
// test can require and a lab configuration can declare.
type Capability string

const (
	// OpenFlowDataplane means the gateway forwards
	// packets through an OpenFlow dataplane.
	OpenFlowDataplane Capability = "openflow-dataplane"
	// HardwareOffload means the gateway offloads
	// forwarding flows onto its network hardware.
	HardwareOffload Capability = "hardware-offload"
	// PhysicalLinks means traffic crosses physical
	// network links between the load host and gateway.
	PhysicalLinks Capability = "physical-links"
)

func knownCapabilities() []Capability {
	return []Capability{
		OpenFlowDataplane,
		HardwareOffload,
		PhysicalLinks,
	}
}

// ParseCapability validates a raw capability string and
// returns its typed Capability value.
//
// Callstack: lab > [ParseCapability]
//
// Called by:
//
//	validateGateway (config.go)
//	validateOne (harness/test.go)
//
// What it does:
//  1. Trims surrounding whitespace and checks the
//     value against the supported generic capabilities.
//  2. Returns ErrUnknownCapability for unsupported
//     or vendor-specific names.
//
// Example:
//
//	ParseCapability("openflow-dataplane") returns
//	lab.OpenFlowDataplane and a nil error.
func ParseCapability(raw string) (Capability, error) {
	trimmed := Capability(strings.TrimSpace(raw))
	if slices.Contains(knownCapabilities(), trimmed) {
		return trimmed, nil
	}

	slog.Error("unsupported gateway capability", "capability", raw, "err", ErrUnknownCapability)

	return "", fmt.Errorf("%w: %q", ErrUnknownCapability, raw)
}
