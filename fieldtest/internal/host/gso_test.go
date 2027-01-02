package host_test

import (
	"errors"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/host"
	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestValidateUDPGSOSpec(t *testing.T) {
	t.Parallel()

	valid := runner.ThroughputSpec{
		Protocol:        "udp",
		Bidirectional:   true,
		Reverse:         false,
		ParallelStreams: 0,
		Duration:        10 * time.Second,
		Bitrate:         "0",
		PayloadBytes:    1440,
		ServerNS:        "isp-a",
		ServerBind:      "2001:db8:20::2",
		ClientNS:        "probe",
		ClientBind:      "fd00:10::2",
		TargetAddr:      "2001:db8:20::2",
		Port:            5530,
		MTUPortStride:   20,
		UploadLink:      "nic0",
		DownloadLink:    "nic1.101",
		Phases:          nil,
	}

	params, err := host.ValidateUDPGSOSpec(valid, 1500)
	if err != nil {
		t.Fatalf("ValidateUDPGSOSpec() unexpected error: %v", err)
	}

	if !params.ServerIsIPv6 || !params.ClientIsIPv6 || params.SegmentBytes != 1440 ||
		params.SegmentsPerBatch != 44 || params.BatchBytes != 44*1440 {
		t.Fatalf("params = %+v, want IPv6 segment=1440 batch=44*1440", params)
	}

	badProto := valid
	badProto.Protocol = "tcp"
	if _, err := host.ValidateUDPGSOSpec(badProto, 1500); err == nil {
		t.Fatal("ValidateUDPGSOSpec(tcp) = nil, want error")
	}

	mismatch := valid
	mismatch.ClientBind = "10.0.0.2"
	if _, err := host.ValidateUDPGSOSpec(mismatch, 1500); err == nil {
		t.Fatal("ValidateUDPGSOSpec(family mismatch) = nil, want error")
	}
}

func TestBuildUDPGSOReport(t *testing.T) {
	t.Parallel()

	spec := runner.ThroughputSpec{
		Protocol:      "udp",
		Bidirectional: true,
	}
	counters := host.UDPGSOCounters{
		ClientTxBytes:   25_000_000_000,
		ClientTxPackets: 1000,
		ServerRxBytes:   25_000_000_000,
		ServerRxPackets: 990,
		ServerTxBytes:   20_000_000_000,
		ServerTxPackets: 800,
		ClientRxBytes:   20_000_000_000,
		ClientRxPackets: 800,
	}
	upDelta := runner.LinkStats{TxPackets: 1000, RxPackets: 800}
	downDelta := runner.LinkStats{TxPackets: 800, RxPackets: 990}

	rep := host.BuildUDPGSOReport(spec, 10.0, counters, upDelta, downDelta)
	if rep.UploadMbps != 20000 || rep.DownloadMbps != 16000 || rep.TotalMbps != 36000 {
		t.Fatalf(
			"Mbps = (%v, %v, %v), want (20000, 16000, 36000)",
			rep.UploadMbps,
			rep.DownloadMbps,
			rep.TotalMbps,
		)
	}

	if rep.UDPPackets != 1800 || rep.UDPLostPackets != 10 {
		t.Fatalf("UDP packets = (%d, lost=%d), want (1800, 10)", rep.UDPPackets, rep.UDPLostPackets)
	}

	if _, err := (runner.UDPGSOThroughputDriver{}).Run(t.Context(), nil, spec, 1500); !errors.Is(
		err,
		runner.ErrUDPGSOUnsupported,
	) {
		t.Fatalf("UDPGSOThroughputDriver.Run(nil) error = %v, want ErrUDPGSOUnsupported", err)
	}
}
