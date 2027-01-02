package resolver

// Background worker execution isolates systemd-resolved D-Bus IPC and journal
// directory fsyncs from Controller.runLoop. Rapid link or config updates
// coalesce into the latest desired intent snapshot.
//
// Example:
//
//	DHCPv4 updates DNS on enwan0 -> Reconcile queues snapshot and returns immediately

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"reflect"
	"slices"

	"goodkind.io/mwan/core/dnsresolver"
)

var errResolverWorkerPanic = errors.New("resolver worker panicked")

type resolverRequest struct {
	generation uint64
	intents    []dnsresolver.Intent
}

type resolverResult struct {
	generation uint64
	intents    []dnsresolver.Intent
	err        error
	consumed   bool
}

func cloneIntents(intents []dnsresolver.Intent) []dnsresolver.Intent {
	if len(intents) == 0 {
		return nil
	}

	cloned := make([]dnsresolver.Intent, len(intents))
	for idx, intent := range intents {
		if len(intent.DNS) > 0 {
			dnsCopy := make([]dnsresolver.DNS, len(intent.DNS))
			for dnsIdx, server := range intent.DNS {
				server.Address = slices.Clone(server.Address)
				dnsCopy[dnsIdx] = server
			}

			intent.DNS = dnsCopy
		} else {
			intent.DNS = nil
		}

		if len(intent.Domains) > 0 {
			intent.Domains = slices.Clone(intent.Domains)
		} else {
			intent.Domains = nil
		}

		cloned[idx] = intent
	}

	return cloned
}

func intentsEqual(left, right []dnsresolver.Intent) bool {
	if len(left) != len(right) {
		return false
	}

	if len(left) == 0 {
		return true
	}

	return reflect.DeepEqual(left, right)
}

func (module *Module) startWorkerLocked(parent context.Context) {
	if module.workerCancel != nil {
		return
	}

	ctx, cancel := context.WithCancel(parent)
	wake := make(chan struct{}, 1)
	done := make(chan struct{})

	module.workerCancel = cancel
	module.workerWake = wake
	module.workerDone = done

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(ctx, "resolver worker loop panicked", "err", recovered)
			}
		}()

		module.runWorker(ctx, wake)
	}()
}

func (module *Module) stopWorker() {
	module.mu.Lock()
	cancel := module.workerCancel
	done := module.workerDone
	module.workerCancel = nil
	module.workerWake = nil
	module.workerDone = nil
	module.pending = nil
	module.mu.Unlock()

	if cancel != nil {
		cancel()
	}

	if done != nil {
		<-done
	}
}

// Wait blocks until the background resolver worker goroutine exits.
//
// Example:
//
//	After controller context cancellation, Wait returns once D-Bus work exits.
func (module *Module) Wait() {
	module.mu.Lock()
	done := module.workerDone
	module.mu.Unlock()

	if done != nil {
		<-done
	}
}

func (module *Module) wakeWorkerLocked() {
	if module.workerWake == nil {
		return
	}

	select {
	case module.workerWake <- struct{}{}:
	default:
	}
}

func (module *Module) runWorker(ctx context.Context, wake <-chan struct{}) {
	for {
		req, log, ok := module.takeNextRequest()
		if !ok {
			select {
			case <-ctx.Done():
				return
			case <-wake:
				continue
			}
		}

		if ctx.Err() != nil {
			module.clearActiveRequest()

			return
		}

		module.executeRequestGuarded(ctx, req, log)
	}
}

func (module *Module) takeNextRequest() (resolverRequest, *slog.Logger, bool) {
	module.mu.Lock()
	defer module.mu.Unlock()

	if module.pending == nil {
		module.workerRunning = false
		module.active = nil

		return resolverRequest{generation: 0, intents: nil}, nil, false
	}

	next := *module.pending
	module.pending = nil
	module.workerRunning = true
	module.active = &next
	log := module.workerLog
	if log == nil {
		log = module.Log
	}

	if log == nil {
		log = slog.Default()
	}

	return next, log, true
}

func (module *Module) clearActiveRequest() {
	module.mu.Lock()
	module.workerRunning = false
	module.active = nil
	module.mu.Unlock()
}

func (module *Module) executeRequestGuarded(
	ctx context.Context,
	req resolverRequest,
	log *slog.Logger,
) {
	defer func() {
		if recovered := recover(); recovered != nil {
			err := fmt.Errorf("%w: %v", errResolverWorkerPanic, recovered)
			log.ErrorContext(ctx, "resolver worker panicked", "err", recovered)
			module.finishRequest(ctx, req, err)
		}
	}()

	apply := module.reconcileFunc
	if apply == nil {
		apply = module.ownership.Reconcile
	}

	err := apply(ctx, req.intents)
	module.finishRequest(ctx, req, err)
}

func (module *Module) finishRequest(
	ctx context.Context,
	req resolverRequest,
	err error,
) {
	if ctx.Err() != nil && errors.Is(err, context.Canceled) {
		module.clearActiveRequest()

		return
	}

	module.mu.Lock()
	module.workerRunning = false
	module.active = nil

	if req.generation != module.generation || module.pending != nil {
		module.mu.Unlock()

		return
	}

	prevErr := error(nil)
	hadPrev := module.lastCompleted != nil
	if hadPrev {
		prevErr = module.lastCompleted.err
	}

	module.lastCompleted = &resolverResult{
		generation: req.generation,
		intents:    req.intents,
		err:        err,
		consumed:   false,
	}

	shouldNotify := err != nil || (hadPrev && prevErr != nil)
	var requestReconcile func(string)
	if module.Env != nil {
		requestReconcile = module.Env.RequestReconcile
	}

	module.mu.Unlock()

	if shouldNotify && requestReconcile != nil {
		reason := "resolver configuration applied"
		if err != nil {
			reason = "resolver configuration failed"
		}

		requestReconcile(reason)
	}
}
