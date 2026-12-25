package controller

import (
	"context"
	"log/slog"
	"sync"
	"time"

	"goodkind.io/mwan/daemon/internal/netif"
)

const slogPairStride = 2

// BaseModule stores shared controller module state and supplies default
// no-op hooks.
type BaseModule struct {
	sync.Mutex

	name string
	Env  *Env
	Log  *slog.Logger
}

// NewBaseModule initializes shared state for a controller module during
// construction before Controller.Run invokes Init.
//
// Returned BaseModule stores name for Name lookups and leaves Env and Log
// nil until InitBase binds them during Init. It does not start goroutines or
// open OS resources.
//
// Example:
//
//	Before Init: Name returns "links" while Env and Log remain nil
//	After Init:  Env binds daemon state and Log tags module=links
func NewBaseModule(name string) BaseModule {
	return BaseModule{
		Mutex: sync.Mutex{},
		name:  name,
		Env:   nil,
		Log:   nil,
	}
}

// InitBase stores env and derives the module logger for an embedding module.
//
// Attributes are passed as flat string key/value pairs; a trailing unpaired
// element is ignored. Building a slice of [slog.Attr] avoids empty
// interfaces.
//
// Example:
//
//	Input:  attrs "module", "links" during daemon startup
//	Output: logger tagging every links record with module=links
func (b *BaseModule) InitBase(env *Env, attrs ...string) *slog.Logger {
	b.Env = env
	if len(attrs) < slogPairStride {
		b.Log = env.Log

		return b.Log
	}

	sattrs := make([]slog.Attr, 0, len(attrs)/slogPairStride)
	for i := 0; i+1 < len(attrs); i += slogPairStride {
		sattrs = append(sattrs, slog.String(attrs[i], attrs[i+1]))
	}

	b.Log = slog.New(env.Log.Handler().WithAttrs(sattrs))

	return b.Log
}

// Name returns the stable module identifier used in logs and config.
//
// Controller reads Name when indexing modules, formatting log attributes,
// and matching entries in ModuleConfigs.
//
// Example:
//
//	Input:  BaseModule constructed for the links subsystem
//	Output: returns "links" for registry lookups and log tags
func (b *BaseModule) Name() string {
	return b.name
}

// OnKernelEvent is the default kernel event hook for embedding modules.
//
// Modules that ignore netlink events inherit this method and return nil
// without inspecting event fields.
//
// Example:
//
//	Input:  link-up event for enwan0 delivered to a module without a hook
//	Output: returns nil without altering kernel or module state
func (b *BaseModule) OnKernelEvent(
	_ context.Context,
	_ *slog.Logger,
	_ netif.Event,
) error {
	return nil
}

// EvaluateAlerts is the default alert evaluation hook for embedding modules.
//
// Modules that emit alerts from other paths or emit alerts only on errors
// inherit this method and leave alert state unchanged on each tick.
//
// Example:
//
//	Input:  periodic tick delivered to a module without alert rules
//	Output: returns immediately without calling notify.Notifier
func (b *BaseModule) EvaluateAlerts(_ context.Context, _ *slog.Logger, _ time.Time) {
}
