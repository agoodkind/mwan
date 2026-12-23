package harness

// LIFO undo journal folded into harness so every reversible load-host
// mutation (link MTU changes, nftables drop rules, route deletions, route
// watchers) is undone in reverse order on return, error, panic, or interrupt.
//
// Example:
//
//	Recording an MTU change followed by an nftables drop rule removes the
//	nftables rule first and then restores the original MTU.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"os/signal"
	"slices"
	"sync"
	"syscall"
)

// ErrPanicRecovered reports that an action panicked
// and the undo journal restored all recorded mutations.
var ErrPanicRecovered = errors.New("action panicked; journal restored")

type undoEntry struct {
	name string
	undo func() error
}

type undoJournal struct {
	mu      sync.Mutex
	entries []undoEntry
}

func newUndoJournal() *undoJournal {
	return &undoJournal{
		mu:      sync.Mutex{},
		entries: nil,
	}
}

func (j *undoJournal) record(name string, undo func() error) {
	if undo == nil {
		return
	}

	j.mu.Lock()
	defer j.mu.Unlock()

	j.entries = append(j.entries, undoEntry{name: name, undo: undo})
}

func (j *undoJournal) restore() error {
	j.mu.Lock()
	pending := j.entries
	j.entries = nil
	j.mu.Unlock()

	var joined error

	for _, item := range slices.Backward(pending) {
		if err := item.undo(); err != nil {
			slog.Error("journal undo failed", "action", item.name, "err", err)
			joined = errors.Join(joined, fmt.Errorf("undo %s: %w", item.name, err))
		}
	}

	return joined
}

func (j *undoJournal) runWithCleanup(
	parent context.Context,
	action func(ctx context.Context) error,
) error {
	ctx, stopSignals := signal.NotifyContext(parent, os.Interrupt, syscall.SIGTERM)
	defer stopSignals()

	var runErr error

	func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				panicErr := fmt.Errorf("%w: %v", ErrPanicRecovered, recovered)
				slog.Error("panic recovered during journaled action", "err", panicErr)
				runErr = errors.Join(runErr, panicErr)
			}
		}()

		runErr = action(ctx)
	}()

	restoreErr := j.restore()

	return errors.Join(runErr, restoreErr)
}
