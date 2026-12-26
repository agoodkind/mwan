package host

import (
	"math"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestParseProcStatTotal(t *testing.T) {
	t.Parallel()

	raw := "cpu  100 10 40 800 50 0 0 0 0 0\n" +
		"cpu0 50 5 20 400 25 0 0 0 0 0\n"

	total, idle, err := ParseProcStatTotal(raw)
	if err != nil {
		t.Fatalf("ParseProcStatTotal: %v", err)
	}

	if total != 1000 || idle != 850 {
		t.Fatalf("ParseProcStatTotal = (total=%d idle=%d), want (1000, 850)", total, idle)
	}

	if _, _, err := ParseProcStatTotal("cpu0 50 5 20 400 25\n"); err == nil {
		t.Fatal("expected error when aggregate cpu row is missing")
	}
}

func TestParseProcMeminfo(t *testing.T) {
	t.Parallel()

	raw := "MemTotal:       65536000 kB\n" +
		"MemFree:        40000000 kB\n" +
		"MemAvailable:   49152000 kB\n"

	totalBytes, usedBytes, err := ParseProcMeminfo(raw)
	if err != nil {
		t.Fatalf("ParseProcMeminfo: %v", err)
	}

	const wantTotal uint64 = 65536000 * 1024
	const wantUsed uint64 = (65536000 - 49152000) * 1024
	if totalBytes != wantTotal || usedBytes != wantUsed {
		t.Fatalf(
			"ParseProcMeminfo = (total=%d used=%d), want (%d, %d)",
			totalBytes,
			usedBytes,
			wantTotal,
			wantUsed,
		)
	}

	if _, _, err := ParseProcMeminfo("MemTotal: 1024 kB\n"); err == nil {
		t.Fatal("expected error when MemAvailable is missing")
	}
}

func TestComputeHostResources(t *testing.T) {
	t.Parallel()

	before := runner.HostResourceSnapshot{
		TotalTicks:    1000,
		IdleTicks:     850,
		MemTotalBytes: 32768 * 1024 * 1024,
		MemUsedBytes:  4096 * 1024 * 1024,
	}
	after := runner.HostResourceSnapshot{
		TotalTicks:    1400,
		IdleTicks:     950,
		MemTotalBytes: 32768 * 1024 * 1024,
		MemUsedBytes:  6144 * 1024 * 1024,
	}

	got := ComputeHostResources(before, after)
	// total delta = 400, idle delta = 100 -> busy = 300/400 = 75.0%.
	if math.Abs(got.CPUPercent-75.0) > 0.01 {
		t.Fatalf("CPUPercent = %.2f, want 75.0", got.CPUPercent)
	}

	if got.MemUsedMiB != 6144 || got.MemTotalMiB != 32768 {
		t.Fatalf("Mem = (%d/%d MiB), want (6144/32768 MiB)", got.MemUsedMiB, got.MemTotalMiB)
	}
}
