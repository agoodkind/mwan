package runner

// Generic throughput driver and optional UDP
// GSO/GRO host capability interfaces. Tests attach
// UDPGSOThroughputDriver to a ThroughputPhase so
// runner orchestration dispatches through an
// interface instead of switching on string modes.
//
// Example:
//
//	A single-flow UDP GSO/GRO phase sets
//	Driver: runner.UDPGSOThroughputDriver{} on a
//	ThroughputPhase; runThroughputPhase calls
//	Driver.Run, which type-asserts host.(UDPGSOHost).

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
)

// ErrUDPGSOUnsupported reports that the active
// load host does not implement UDP GSO/GRO
// throughput measurement.
var ErrUDPGSOUnsupported = errors.New("host does not support UDP GSO/GRO throughput")

// ThroughputDriver executes one resolved
// throughput phase against host.
type ThroughputDriver interface {
	Run(ctx context.Context, host Host, spec ThroughputSpec, mtu int) (ThroughputReport, error)
}

// UDPGSOHost is an optional capability for load
// hosts that measure single-flow UDP throughput
// with Linux UDP_SEGMENT (GSO) and UDP_GRO.
type UDPGSOHost interface {
	RunUDPGSOThroughput(ctx context.Context, spec ThroughputSpec, mtu int) (ThroughputReport, error)
}

// UDPGSOThroughputDriver dispatches a
// ThroughputPhase to a host implementing
// UDPGSOHost.
type UDPGSOThroughputDriver struct{}

// Run type-asserts host to UDPGSOHost and runs a
// single-flow UDP GSO/GRO measurement.
//
// Callstack: cli > runner > [udpgso] > host
//
// Called by:
//
//	runThroughputPhase (throughput.go)
//
// What it does:
//  1. Checks whether host implements UDPGSOHost.
//  2. Fails loudly with ErrUDPGSOUnsupported when
//     host lacks that capability.
//  3. Delegates to RunUDPGSOThroughput otherwise.
//
// Example:
//
//	On LinuxHost, Run invokes UDP_SEGMENT/UDP_GRO
//	sockets; on a non-Linux stub, Run returns
//	ErrUDPGSOUnsupported.
func (UDPGSOThroughputDriver) Run(
	ctx context.Context,
	host Host,
	spec ThroughputSpec,
	mtu int,
) (ThroughputReport, error) {
	gsoHost, ok := host.(UDPGSOHost)
	if !ok {
		slog.Error(
			"host lacks UDP GSO throughput capability",
			"protocol",
			spec.Protocol,
			"port",
			spec.Port,
			"err",
			ErrUDPGSOUnsupported,
		)

		return ThroughputReport{
			Protocol:          spec.Protocol,
			DurationSeconds:   0,
			UploadMbps:        0,
			DownloadMbps:      0,
			TotalMbps:         0,
			UploadPPS:         0,
			DownloadPPS:       0,
			TotalPPS:          0,
			UploadRetransmits: 0,
			UDPLostPackets:    0,
			UDPPackets:        0,
			Phases:            nil,
		}, fmt.Errorf("%w: protocol=%s port=%d", ErrUDPGSOUnsupported, spec.Protocol, spec.Port)
	}

	rep, err := gsoHost.RunUDPGSOThroughput(ctx, spec, mtu)
	if err != nil {
		slog.Error(
			"UDP GSO throughput failed",
			"protocol",
			spec.Protocol,
			"port",
			spec.Port,
			"err",
			err,
		)

		return rep, fmt.Errorf("UDP GSO throughput: %w", err)
	}

	return rep, nil
}
