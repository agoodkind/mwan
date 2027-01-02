package gateway

// Unit tests for gateway BGP manual control and
// daemon journal inspection.
//
// Example:
//
//	ReadDaemonJournal returns errSSHHostMissing
//	when SSH config is unset.

import (
	"errors"
	"log/slog"
	"testing"
)

func TestReadDaemonJournalRequiresSSHConfig(t *testing.T) {
	t.Parallel()

	client := &Client{
		logger: slog.New(slog.DiscardHandler),
	}

	if _, err := client.ReadDaemonJournal(t.Context(), 50); !errors.Is(err, errSSHHostMissing) {
		t.Fatalf("ReadDaemonJournal() err = %v, want %v", err, errSSHHostMissing)
	}
}
