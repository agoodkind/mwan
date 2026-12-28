package gateway

// Unit tests for physical port counter parsing verify mlx5 ethtool -S counter
// extraction, strict failures on empty output or missing physical counters, and
// port-name validation before SSH execution.
//
// Example:
//
//	Running go test ./internal/gateway verifies parseEthtoolPhyCounters extracts
//	rx_packets_phy and tx_packets_phy and rejects output that only contains
//	software rx_packets and tx_packets lines.

import (
	"errors"
	"log/slog"
	"testing"
)

const sampleEthtoolOutput = `NIC statistics:
     rx_packets: 1200
     tx_packets: 1100
     rx_bytes: 180000
     tx_bytes: 165000
     rx_packets_phy: 54321
     tx_packets_phy: 98765
     rx_bytes_phy: 81481500
     tx_bytes_phy: 148147500
`

func TestParseEthtoolPhyCountersSuccess(t *testing.T) {
	t.Parallel()

	got, err := parseEthtoolPhyCounters(sampleEthtoolOutput)
	if err != nil {
		t.Fatalf("parseEthtoolPhyCounters returned error: %v", err)
	}

	if got.RxPacketsPhy != 54321 {
		t.Fatalf("RxPacketsPhy = %d, want 54321", got.RxPacketsPhy)
	}

	if got.TxPacketsPhy != 98765 {
		t.Fatalf("TxPacketsPhy = %d, want 98765", got.TxPacketsPhy)
	}
}

func TestParseEthtoolPhyCountersFailures(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name    string
		output  string
		wantErr error
	}{
		{
			name:    "empty output",
			output:  "",
			wantErr: errEthtoolOutputEmpty,
		},
		{
			name:    "whitespace only",
			output:  "   \n\t\n",
			wantErr: errEthtoolOutputEmpty,
		},
		{
			name:    "software counters only",
			output:  "NIC statistics:\n     rx_packets: 100\n     tx_packets: 200\n",
			wantErr: errEthtoolCounterMissing,
		},
		{
			name:    "missing tx_packets_phy",
			output:  "NIC statistics:\n     rx_packets_phy: 100\n",
			wantErr: errEthtoolCounterMissing,
		},
		{
			name:    "missing rx_packets_phy",
			output:  "NIC statistics:\n     tx_packets_phy: 200\n",
			wantErr: errEthtoolCounterMissing,
		},
		{
			name:    "invalid counter value",
			output:  "NIC statistics:\n     rx_packets_phy: 100\n     tx_packets_phy: nope\n",
			wantErr: errEthtoolCounterInvalid,
		},
		{
			name:    "negative counter value",
			output:  "NIC statistics:\n     rx_packets_phy: -5\n     tx_packets_phy: 200\n",
			wantErr: errEthtoolCounterInvalid,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				_, err := parseEthtoolPhyCounters(tc.output)
				if !errors.Is(err, tc.wantErr) {
					t.Fatalf("parseEthtoolPhyCounters error = %v, want %v", err, tc.wantErr)
				}
			},
		)
	}
}

func TestPortPhyCountersValidation(t *testing.T) {
	t.Parallel()

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
	}

	if _, err := client.PortPhyCounters(t.Context(), nil); !errors.Is(err, errPortListEmpty) {
		t.Fatalf("PortPhyCounters(nil) error = %v, want %v", err, errPortListEmpty)
	}

	if _, err := client.PortPhyCounters(t.Context(), []string{""}); !errors.Is(
		err,
		errPortNameInvalid,
	) {
		t.Fatalf("PortPhyCounters(empty name) error = %v, want %v", err, errPortNameInvalid)
	}

	if _, err := client.PortPhyCounters(t.Context(), []string{"p0;rm"}); !errors.Is(
		err,
		errPortNameInvalid,
	) {
		t.Fatalf("PortPhyCounters(bad name) error = %v, want %v", err, errPortNameInvalid)
	}

	if _, err := client.PortPhyCounters(t.Context(), []string{"p0", "p1"}); !errors.Is(
		err,
		errSSHHostMissing,
	) {
		t.Fatalf("PortPhyCounters(valid) error = %v, want %v", err, errSSHHostMissing)
	}
}
