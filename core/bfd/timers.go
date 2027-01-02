// Package bfd defines shared Bidirectional Forwarding Detection timer settings.
package bfd

import (
	"errors"
	"math"
)

// MaxIntervalMillis is the largest millisecond interval that fits in the 32-bit
// microsecond field of a BFD control packet.
const MaxIntervalMillis uint32 = math.MaxUint32 / 1000

// ErrInterval reports a BFD timer interval that exceeds MaxIntervalMillis.
var ErrInterval = errors.New("BFD interval exceeds the protocol limit")

// Timers configures optional BFD transmission, reception, and detection
// settings. Zero values use the implementation defaults.
type Timers struct {
	MinTxMillis uint32 `json:"min-tx-millis,omitempty" toml:"min_tx_millis"`
	MinRxMillis uint32 `json:"min-rx-millis,omitempty" toml:"min_rx_millis"`
	Multiplier  uint8  `json:"multiplier,omitempty"    toml:"multiplier"`
}

// Validate checks that the configured intervals fit within MaxIntervalMillis.
//
// Each BFD control packet encodes intervals as 32-bit microsecond counters.
// Values above MaxIntervalMillis overflow the wire representation and return
// ErrInterval.
//
// Example:
//
//	{"min-tx-millis": 100, "min-rx-millis": 300, "multiplier": 3}
func (t Timers) Validate() error {
	if max(t.MinTxMillis, t.MinRxMillis) > MaxIntervalMillis {
		return ErrInterval
	}

	return nil
}
