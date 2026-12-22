package cardmetrics_test

// Unit tests for ethtool statistic mapping and PCI address resolution verify
// physical phy preference, local Sub-Function fallback, drop summing, and
// PCI slot normalization without hardware dependencies.
//
// Example:
//
//	Input:  ethtool stats with rx_packets_phy, tx0_dropped, and dev_internal_queue_oob
//	Output: structured counters with TXQueueDrops summed and HasInternalQueueOOB true

import (
	"os"
	"path/filepath"
	"testing"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

func TestParseEthtoolStatsPhysicalAndDrops(t *testing.T) {
	t.Parallel()

	names := []string{
		"rx_packets_phy",
		"tx_packets_phy",
		"rx_bytes_phy",
		"tx_bytes_phy",
		"rx_packets",
		"tx_packets",
		"rx_discards_phy",
		"tx_discards_phy",
		"rx_out_of_buffer",
		"rx_steer_missed_packets",
		"rx_oversize_pkts_phy",
		"rx_oversize_pkts_buffer",
		"rx_pause_ctrl_phy",
		"tx_pause_ctrl_phy",
		"rx_mac_control_phy",
		"tx_mac_control_phy",
		"dev_internal_queue_oob",
		"tx_queue_dropped",
		"tx0_dropped",
		"tx3_dropped",
	}
	values := []uint64{
		1000,
		900,
		64000,
		57600,
		10,
		20,
		3,
		4,
		5,
		6,
		7,
		8,
		9,
		11,
		12,
		13,
		42,
		2,
		5,
		8,
	}

	got := cardmetrics.ParseEthtoolStats(names, values)
	if got.RXPacketsPhy != 1000 || got.TXPacketsPhy != 900 {
		t.Fatalf("unexpected phy packet counts: rx=%d tx=%d", got.RXPacketsPhy, got.TXPacketsPhy)
	}

	if got.RXBytesPhy != 64000 || got.TXBytesPhy != 57600 {
		t.Fatalf("unexpected phy byte counts: rx=%d tx=%d", got.RXBytesPhy, got.TXBytesPhy)
	}

	if got.RXDiscardsPhy != 3 || got.TXDiscardsPhy != 4 ||
		got.RXOutOfBuffer != 5 || got.RXSteerMissedPackets != 6 {
		t.Fatalf("unexpected drop counters: %+v", got)
	}

	if got.OversizeDrops != 15 {
		t.Fatalf("expected OversizeDrops 15, got %d", got.OversizeDrops)
	}

	if got.TXQueueDrops != 15 {
		t.Fatalf("expected TXQueueDrops 15, got %d", got.TXQueueDrops)
	}

	if got.RXPauseCtrlPhy != 9 || got.TXPauseCtrlPhy != 11 ||
		got.RXMACControlPhy != 12 || got.TXMACControlPhy != 13 {
		t.Fatalf("unexpected pause counters: %+v", got)
	}

	if !got.HasInternalQueueOOB || got.DevInternalQueueOOB != 42 {
		t.Fatalf(
			"unexpected chip OOB: has=%t val=%d",
			got.HasInternalQueueOOB,
			got.DevInternalQueueOOB,
		)
	}
}

func TestParseEthtoolStatsSubFunctionFallback(t *testing.T) {
	t.Parallel()

	names := []string{"rx_packets", "tx_packets", "rx_bytes", "tx_bytes"}
	values := []uint64{27, 25, 2400, 2200}

	got := cardmetrics.ParseEthtoolStats(names, values)
	if got.RXPacketsPhy != 27 || got.TXPacketsPhy != 25 ||
		got.RXBytesPhy != 2400 || got.TXBytesPhy != 2200 {
		t.Fatalf("unexpected Sub-Function fallback counters: %+v", got)
	}

	if got.HasInternalQueueOOB {
		t.Fatal("expected HasInternalQueueOOB false when counter absent")
	}
}

func TestPCISlotAndDPDKAddressParsing(t *testing.T) {
	t.Parallel()

	if got := cardmetrics.PCISlotFromAddress("0000:03:00.0"); got != "0000:03:00" {
		t.Fatalf("expected slot 0000:03:00, got %q", got)
	}

	if got := cardmetrics.PCISlotFromAddress("0000:03:00.1"); got != "0000:03:00" {
		t.Fatalf("expected same slot for port 1, got %q", got)
	}

	cases := map[string]string{
		"0000:03:00.0,representor=[0]":         "0000:03:00.0",
		"bus=pci,addr=03:00.1/representor=[1]": "0000:03:00.1",
		"pci:0000:03:00.0":                     "0000:03:00.0",
		"not-a-pci-device":                     "",
	}

	for input, want := range cases {
		if got := cardmetrics.ParseDPDKPCIAddress(input); got != want {
			t.Errorf("ParseDPDKPCIAddress(%q) = %q, want %q", input, got, want)
		}
	}
}

func TestResolveInterfacePCIAddress(t *testing.T) {
	t.Parallel()

	root := t.TempDir()
	pciDir := filepath.Join(root, "devices", "pci0000:00", "0000:03:00.0")
	if err := os.MkdirAll(pciDir, 0o755); err != nil {
		t.Fatalf("create pci dir: %v", err)
	}

	netDir := filepath.Join(root, "net", "p0")
	if err := os.MkdirAll(netDir, 0o755); err != nil {
		t.Fatalf("create net dir: %v", err)
	}

	if err := os.Symlink(pciDir, filepath.Join(netDir, "device")); err != nil {
		t.Fatalf("symlink device: %v", err)
	}

	netRoot := filepath.Join(root, "net")
	got := cardmetrics.ResolveInterfacePCIAddress(netRoot, "p0")
	if got != "0000:03:00.0" {
		t.Fatalf("expected PCI address 0000:03:00.0, got %q", got)
	}

	if bad := cardmetrics.ResolveInterfacePCIAddress(netRoot, "../p0"); bad != "" {
		t.Fatalf("expected empty result for non-local name, got %q", bad)
	}
}
