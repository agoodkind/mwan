package runner

// Multi-phase iperf3 throughput orchestration and aggregation for fieldtest
// MTU runs. Resolves per-phase and per-MTU-pass ports via
// ResolveThroughputPort so consecutive TCP phases do not collide in TIME_WAIT,
// emits structured phase start and completion logs, and combines phase reports
// into one ThroughputReport.
//
// Example:
//
//	Running upload (port 5301), download (port 5302), and bidirectional
//	(port 5303) phases at MTU 1500 produces one aggregated ThroughputReport
//	containing all three ThroughputPhaseReport entries.

import (
	"context"
	"fmt"
	"log/slog"
)

func runThroughputSpec(
	ctx context.Context,
	spec ThroughputSpec,
	mtu int,
	mtuIdx int,
	host Host,
	logger *slog.Logger,
) (ThroughputReport, error) {
	if len(spec.Phases) == 0 {
		spec.Port = ResolveThroughputPort(
			spec,
			ThroughputPhase{
				Name:            "",
				Bidirectional:   false,
				Reverse:         false,
				Port:            0,
				PayloadBytes:    0,
				PayloadMTUMinus: 0,
				Spec:            nil,
				Driver:          nil,
			},
			mtuIdx,
		)

		rep, err := host.RunThroughput(ctx, spec, mtu)
		if err != nil {
			logger.Error("single-phase throughput failed", "protocol", spec.Protocol, "err", err)

			return ThroughputReport{}, fmt.Errorf("single-phase throughput: %w", err)
		}

		return rep, nil
	}

	phaseReports := make([]ThroughputPhaseReport, 0, len(spec.Phases))
	for _, phase := range spec.Phases {
		phaseRep, err := runThroughputPhase(ctx, spec, phase, mtu, mtuIdx, host, logger)
		if err != nil {
			return ThroughputReport{}, err
		}

		phaseReports = append(phaseReports, phaseRep)
	}

	return aggregateThroughputPhases(spec.Protocol, phaseReports), nil
}

func runThroughputPhase(
	ctx context.Context,
	spec ThroughputSpec,
	phase ThroughputPhase,
	mtu int,
	mtuIdx int,
	host Host,
	logger *slog.Logger,
) (ThroughputPhaseReport, error) {
	phaseSpec := spec
	if phase.Spec != nil {
		phaseSpec = *phase.Spec
	}

	phaseSpec.Bidirectional = phase.Bidirectional
	phaseSpec.Reverse = phase.Reverse
	phaseSpec.Port = ResolveThroughputPort(spec, phase, mtuIdx)
	phaseSpec.PayloadBytes = ResolveThroughputPayloadBytes(phaseSpec, phase, mtu)
	phaseSpec.Phases = nil

	logger.Info(
		"starting throughput phase",
		"phase",
		phase.Name,
		"protocol",
		phaseSpec.Protocol,
		"mtu",
		mtu,
		"port",
		phaseSpec.Port,
		"payload_bytes",
		phaseSpec.PayloadBytes,
	)

	var (
		rep ThroughputReport
		err error
	)
	if phase.Driver != nil {
		rep, err = phase.Driver.Run(ctx, host, phaseSpec, mtu)
	} else {
		rep, err = host.RunThroughput(ctx, phaseSpec, mtu)
	}

	if err != nil {
		logger.Error(
			"throughput phase failed",
			"phase",
			phase.Name,
			"mtu",
			mtu,
			"port",
			phaseSpec.Port,
			"payload_bytes",
			phaseSpec.PayloadBytes,
			"err",
			err,
		)

		return ThroughputPhaseReport{}, fmt.Errorf("phase %s: %w", phase.Name, err)
	}

	logger.Info(
		"finished throughput phase",
		"phase",
		phase.Name,
		"protocol",
		phaseSpec.Protocol,
		"mtu",
		mtu,
		"port",
		phaseSpec.Port,
		"payload_bytes",
		phaseSpec.PayloadBytes,
		"upload_mbps",
		rep.UploadMbps,
		"download_mbps",
		rep.DownloadMbps,
		"total_mbps",
		rep.TotalMbps,
		"upload_pps",
		rep.UploadPPS,
		"download_pps",
		rep.DownloadPPS,
		"total_pps",
		rep.TotalPPS,
	)

	return ThroughputPhaseReport{
		Name:          phase.Name,
		Bidirectional: phase.Bidirectional,
		PayloadBytes:  phaseSpec.PayloadBytes,
		Report:        rep,
	}, nil
}

func aggregateThroughputPhases(
	protocol string,
	phases []ThroughputPhaseReport,
) ThroughputReport {
	summary := ThroughputReport{
		Protocol:          protocol,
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
		Phases:            phases,
	}

	var bidir *ThroughputReport

	for idx := range phases {
		rep := &phases[idx].Report
		summary.DurationSeconds += rep.DurationSeconds
		summary.UploadRetransmits += rep.UploadRetransmits
		summary.UDPLostPackets += rep.UDPLostPackets
		summary.UDPPackets += rep.UDPPackets

		if rep.UploadMbps > 0 && rep.DownloadMbps > 0 {
			bidir = rep

			continue
		}

		if rep.UploadMbps > 0 {
			summary.UploadMbps = rep.UploadMbps
			summary.UploadPPS = rep.UploadPPS
		}

		if rep.DownloadMbps > 0 {
			summary.DownloadMbps = rep.DownloadMbps
			summary.DownloadPPS = rep.DownloadPPS
		}
	}

	if bidir != nil {
		summary.UploadMbps = bidir.UploadMbps
		summary.DownloadMbps = bidir.DownloadMbps
		summary.TotalMbps = bidir.TotalMbps
		summary.UploadPPS = bidir.UploadPPS
		summary.DownloadPPS = bidir.DownloadPPS
		summary.TotalPPS = bidir.TotalPPS

		return summary
	}

	summary.TotalMbps = summary.UploadMbps + summary.DownloadMbps
	summary.TotalPPS = summary.UploadPPS + summary.DownloadPPS

	return summary
}
