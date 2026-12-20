package bfd_test

import (
	"encoding/json"
	"errors"
	"testing"

	"goodkind.io/mwan/gateway/internal/bfd"
)

func TestTimersValidate(t *testing.T) {
	valid := bfd.Timers{
		MinTxMillis: bfd.MaxIntervalMillis,
		MinRxMillis: bfd.MaxIntervalMillis,
		Multiplier:  3,
	}
	if err := valid.Validate(); err != nil {
		t.Fatalf("valid timers returned %v", err)
	}

	overflowTx := bfd.Timers{MinTxMillis: bfd.MaxIntervalMillis + 1}
	if err := overflowTx.Validate(); !errors.Is(err, bfd.ErrInterval) {
		t.Fatalf("overflow min_tx returned %v, want %v", err, bfd.ErrInterval)
	}

	overflowRx := bfd.Timers{MinRxMillis: bfd.MaxIntervalMillis + 1}
	if err := overflowRx.Validate(); !errors.Is(err, bfd.ErrInterval) {
		t.Fatalf("overflow min_rx returned %v, want %v", err, bfd.ErrInterval)
	}
}

func TestTimersJSON(t *testing.T) {
	input := `{"min-tx-millis":100,"min-rx-millis":300,"multiplier":5}`
	var decoded bfd.Timers
	if err := json.Unmarshal([]byte(input), &decoded); err != nil {
		t.Fatal(err)
	}

	want := bfd.Timers{MinTxMillis: 100, MinRxMillis: 300, Multiplier: 5}
	if decoded != want {
		t.Fatalf("decoded timers = %+v, want %+v", decoded, want)
	}

	encoded, err := json.Marshal(bfd.Timers{})
	if err != nil {
		t.Fatal(err)
	}

	if string(encoded) != "{}" {
		t.Fatalf("empty timers encoded as %s, want {}", encoded)
	}
}
