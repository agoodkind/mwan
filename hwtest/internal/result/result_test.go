package result

import (
	"testing"
	"time"
)

func TestMeasurementStateInvariants(t *testing.T) {
	measured := Measured("p0_rx_packets", 42, UnitPackets, "ethtool")
	if err := measured.Validate(); err != nil {
		t.Fatalf("valid measured failed: %v", err)
	}

	missing := NotMeasured("dpdk_oob", UnitPackets, "dpdk_xstats.json", "empty file")
	if missing.Value != nil {
		t.Fatalf("NotMeasured must keep Value nil, got %v", *missing.Value)
	}

	if err := missing.Validate(); err != nil {
		t.Fatalf("valid not_measured failed: %v", err)
	}

	zero := 0.0
	bad := Measurement{Name: "dpdk_oob", State: StateNotMeasured, Value: &zero, Unit: UnitPackets}
	if err := bad.Validate(); err == nil {
		t.Fatal("Validate accepted numeric value on not_measured, want error")
	}

	badMeasured := Measurement{Name: "p0_rx", State: StateMeasured, Value: nil, Unit: UnitPackets}
	if err := badMeasured.Validate(); err == nil {
		t.Fatal("Validate accepted nil value on measured, want error")
	}
}

func TestCanReuseCachedStep(t *testing.T) {
	now := time.Date(2026, 12, 23, 0, 0, 0, 0, time.UTC)
	base := RunIdentity{
		RunLabel:        "m31",
		StartUTC:        now,
		EndUTC:          now.Add(time.Minute),
		HarnessCommit:   "abc",
		MwanBinaryHash:  "bin1",
		ConfigHash:      "cfg1",
		OVSVersion:      "3.5.0",
		FirmwareVersion: "24.40.1000",
		LabFileHash:     "lab1",
	}

	if !CanReuseCachedStep(base, base) {
		t.Fatal("expected identical identities to allow cache reuse")
	}

	diffConfig := base
	diffConfig.ConfigHash = "cfg2"
	if CanReuseCachedStep(base, diffConfig) {
		t.Fatal("expected config hash mismatch to reject cache reuse")
	}

	blankBin := base
	blankBin.MwanBinaryHash = ""
	if CanReuseCachedStep(blankBin, base) {
		t.Fatal("expected blank binary hash to reject cache reuse")
	}
}

func TestRunResultExitCode(t *testing.T) {
	pass := RunResult{
		Checks:           []CheckResult{{Name: "control", Status: StatusPass, Required: true}},
		CleanupSucceeded: true,
		StoppedEarly:     false,
	}
	if pass.ExitCode() != 0 {
		t.Fatalf("expected exit code 0, got %d", pass.ExitCode())
	}

	notMeasured := RunResult{
		Checks:           []CheckResult{{Name: "dpdk", Status: StatusNotMeasured, Required: true}},
		CleanupSucceeded: true,
	}
	if notMeasured.ExitCode() == 0 {
		t.Fatal("expected nonzero exit code when required check is not_measured")
	}

	badCleanup := RunResult{
		Checks:           []CheckResult{{Name: "control", Status: StatusPass, Required: true}},
		CleanupSucceeded: false,
	}
	if badCleanup.ExitCode() == 0 {
		t.Fatal("expected nonzero exit code when cleanup failed")
	}
}
