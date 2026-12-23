package ledger

import (
	"encoding/json"
	"os"
	"testing"

	"goodkind.io/mwan/hwtest/internal/counters"
	"goodkind.io/mwan/hwtest/internal/result"
)

func TestLedgerBalancesExactLoss(t *testing.T) {
	report := Evaluate(HopCounts{
		SenderNICPackets:    1000,
		CardInputPackets:    1000,
		CardOutputPackets:   990,
		ReceiverNICPackets:  990,
		ReceiverProgPackets: 990,
		CardDropPackets:     10,
		DPDKState:           result.StateMeasured,
		SoftwarePathPackets: 0,
		OffloadedFlows:      4,
	})
	if !report.Balanced || report.UnexplainedDrops != 0 || report.Limiter != LimiterCard {
		t.Fatalf("unexpected balanced report: %+v", report)
	}
}

func TestLedgerSubtractsControlFrames(t *testing.T) {
	report := Evaluate(HopCounts{
		SenderNICPackets:    1000,
		CardInputPackets:    1025,
		CardControlFrames:   25,
		ReceiverProgPackets: 1000,
		DPDKState:           result.StateMeasured,
	})
	if report.CardAdjustedInput != 1000 || !report.Balanced || report.Limiter != LimiterNone {
		t.Fatalf("unexpected control-frame report: %+v", report)
	}
}

func TestRejectChipWideDoubleCount(t *testing.T) {
	_, err := SumPerPortDrops(
		map[string]int64{
			"p0_rx_discards_phy":     0,
			"dev_internal_queue_oob": 214,
		},
		counters.IsChipWideCounter,
	)
	if err == nil {
		t.Fatal("expected chip-wide counter sum to be rejected")
	}
}

func TestSavedM30IPv4DownloadNotCardLimiter(t *testing.T) {
	dpdkRaw, err := os.ReadFile("testdata/m30_ipv4_download_dpdk_empty.json")
	if err != nil {
		t.Fatalf("read dpdk fixture: %v", err)
	}

	parsedDPDK := counters.ParseDPDKXstats(dpdkRaw, "testdata/m30_ipv4_download_dpdk_empty.json")
	dpdkState := parsedDPDK["dpdk_xstats"].State
	if dpdkState != result.StateNotMeasured {
		t.Fatalf("expected not_measured DPDK state, got %q", dpdkState)
	}

	raw, err := os.ReadFile("testdata/m30_ipv4_download_extract.json")
	if err != nil {
		t.Fatalf("read extract fixture: %v", err)
	}

	var extract struct {
		DnSent        int64 `json:"dn_sent"`
		DnRecv        int64 `json:"dn_recv"`
		CardDropOOB   int64 `json:"card_drop_oob"`
		PeerNICRXDrop int64 `json:"peer_nic_rx_drop"`
		PeerQdiscDrop int64 `json:"peer_qdisc_drop"`
	}
	if err := json.Unmarshal(raw, &extract); err != nil {
		t.Fatalf("decode extract fixture: %v", err)
	}

	report := Evaluate(HopCounts{
		SenderNICPackets:     extract.DnSent,
		ReceiverProgPackets:  extract.DnRecv,
		CardDropPackets:      extract.CardDropOOB,
		PeerNICDropPackets:   extract.PeerNICRXDrop,
		PeerQdiscDropPackets: extract.PeerQdiscDrop,
		DPDKState:            dpdkState,
	})
	if report.Balanced || report.Limiter != LimiterUnknown {
		t.Fatalf("m30 IPv4 download must not label card as limiter, got %+v", report)
	}

	if report.UnexplainedDrops != 4194793 {
		t.Fatalf("UnexplainedDrops = %d, want 4194793", report.UnexplainedDrops)
	}
}
