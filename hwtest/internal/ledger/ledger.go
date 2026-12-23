// Package ledger builds and balances a per-step packet ledger across the
// sender program, sender NIC, card ports, receiver NIC, and receiver program.
//
// Example:
//
//	If 10 packets vanish between the sender NIC and receiver NIC and
//	measured drop counters explain all 10, Balanced is true. If 2 packets
//	remain unexplained, Limiter is "limiter unknown".
package ledger

import (
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/hwtest/internal/result"
)

var errChipWidePerPort = errors.New("chip-wide counter cannot be summed per port")

const (
	// LimiterUnknown is returned whenever the packet ledger does not balance
	// or a required counter was not measured.
	LimiterUnknown = "limiter unknown"
	// LimiterNone indicates balanced zero-loss delivery at the offered rate.
	LimiterNone = "none"
	// LimiterCard indicates balanced drops attributed solely to card drops.
	LimiterCard = "card"
	// LimiterPeerNIC indicates balanced drops attributed to peer NIC drops.
	LimiterPeerNIC = "peer_nic"
	// LimiterPeerQdisc indicates balanced drops attributed to peer qdisc drops.
	LimiterPeerQdisc = "peer_qdisc"
	// LimiterSocket indicates balanced drops attributed to UDP socket drops.
	LimiterSocket = "receiver_socket"
	// LimiterMixed indicates balanced drops across multiple measured places.
	LimiterMixed = "mixed"
)

// HopCounts stores packet counts and drop counters read over one time window.
type HopCounts struct {
	SenderProgramPackets int64
	SenderNICPackets     int64
	CardInputPackets     int64
	CardOutputPackets    int64
	ReceiverNICPackets   int64
	ReceiverProgPackets  int64
	CardControlFrames    int64
	CardDropPackets      int64
	PeerNICDropPackets   int64
	PeerQdiscDropPackets int64
	ReceiverSocketDrops  int64
	SoftwarePathPackets  int64
	OffloadedFlows       int64
	DPDKState            result.State
}

// Report stores the balanced or unbalanced outcome of one packet ledger.
type Report struct {
	OfferedWirePackets int64
	DeliveredPackets   int64
	CardAdjustedInput  int64
	TotalLoss          int64
	AttributedDrops    int64
	UnexplainedDrops   int64
	Balanced           bool
	Limiter            string
	DPDKState          result.State
	SoftwarePath       int64
	OffloadedFlows     int64
}

// Evaluate reconciles hop packet counts against measured drop counters.
//
// It counts offered load on the wire (SenderNICPackets), subtracts card
// control frames before comparing card ports, refuses to attribute a limiter
// when DPDK is not measured, and returns LimiterUnknown whenever unexplained
// packets remain.
//
// Example:
//
//	An unbalanced step with 1 card drop and 20 unexplained packets returns
//	Balanced=false and Limiter="limiter unknown".
func Evaluate(counts HopCounts) Report {
	offered := counts.SenderNICPackets
	delivered := counts.ReceiverProgPackets
	cardIn := counts.CardInputPackets - counts.CardControlFrames
	totalLoss := offered - delivered
	attributed := counts.CardDropPackets +
		counts.PeerNICDropPackets +
		counts.PeerQdiscDropPackets +
		counts.ReceiverSocketDrops
	unexplained := totalLoss - attributed

	balanced := counts.DPDKState == result.StateMeasured && unexplained == 0 && totalLoss >= 0
	limiter := LimiterUnknown
	if balanced {
		limiter = classifyLimiter(counts, totalLoss)
	}

	return Report{
		OfferedWirePackets: offered,
		DeliveredPackets:   delivered,
		CardAdjustedInput:  cardIn,
		TotalLoss:          totalLoss,
		AttributedDrops:    attributed,
		UnexplainedDrops:   unexplained,
		Balanced:           balanced,
		Limiter:            limiter,
		DPDKState:          counts.DPDKState,
		SoftwarePath:       counts.SoftwarePathPackets,
		OffloadedFlows:     counts.OffloadedFlows,
	}
}

func classifyLimiter(counts HopCounts, totalLoss int64) string {
	if totalLoss == 0 {
		return LimiterNone
	}

	card := counts.CardDropPackets > 0
	nic := counts.PeerNICDropPackets > 0
	qdisc := counts.PeerQdiscDropPackets > 0
	sock := counts.ReceiverSocketDrops > 0

	matches := 0
	if card {
		matches++
	}

	if nic {
		matches++
	}

	if qdisc {
		matches++
	}

	if sock {
		matches++
	}

	if matches > 1 {
		return LimiterMixed
	}

	if card {
		return LimiterCard
	}

	if nic {
		return LimiterPeerNIC
	}

	if qdisc {
		return LimiterPeerQdisc
	}

	if sock {
		return LimiterSocket
	}

	return LimiterUnknown
}

// SumPerPortDrops rejects chip-wide counters so callers cannot add a single
// chip-wide counter once per port.
//
// It returns an error when any provided counter key is chip-wide.
//
// Example:
//
//	Passing {"p0": 1, "dev_internal_queue_oob": 5} returns an error
//	explaining that chip-wide counters cannot be summed per port.
func SumPerPortDrops(portDrops map[string]int64, isChipWide func(string) bool) (int64, error) {
	var total int64

	for name, count := range portDrops {
		if isChipWide(name) {
			slog.Warn("rejected chip-wide counter in per-port sum", "counter", name)

			return 0, fmt.Errorf("%w: %s", errChipWidePerPort, name)
		}

		total += count
	}

	return total, nil
}
