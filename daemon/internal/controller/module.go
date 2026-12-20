package controller

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"
	"sort"
	"sync"
	"sync/atomic"
	"time"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// Module defines one feature that the ifmgr daemon manages. The WAN role
// selects the modules in dependency order. The daemon constructs each module
// through its registered Constructor and dispatches lifecycle calls to it.
// Methods must support concurrent calls because Reconcile and OnKernelEvent
// can run in different goroutines.
type Module interface {
	// Name returns the module identifier used in configuration and logs. It must
	// match the module registry key.
	Name() string

	// Init is called once before the daemon enters its main loop. The
	// module receives an Env granting access to the shared netif primitives,
	// the alert manager, and a logger pre-bound with the module name.
	// Returning a non-nil error fails the daemon startup.
	Init(ctx context.Context, env *Env) error

	// Reconcile is called once at startup (after Init for all modules) and
	// then on every reconcile tick. Modules run in role order and MUST be
	// idempotent. A module that requires an earlier result must verify it
	// before changing kernel state.
	Reconcile(ctx context.Context, log *slog.Logger) error

	// OnKernelEvent is called for every netif.Event that arrives from the
	// monitor. Modules filter by interface and event kind themselves.
	OnKernelEvent(ctx context.Context, log *slog.Logger, ev netif.Event) error

	// EvaluateAlerts is called on every reconcile tick after Reconcile. The
	// module inspects its own state, decides whether any alert should fire,
	// and emits via env.Alerts. The argument is the wall-clock now used by
	// the dispatcher so that modules and the alert manager agree on time.
	EvaluateAlerts(ctx context.Context, log *slog.Logger, now time.Time)
}

// ModuleShutdown releases process-owned resources after cancellation, including
// resources acquired by an Init that returned an error or disabled the module.
type ModuleShutdown interface {
	Shutdown(ctx context.Context, log *slog.Logger) error
}

// ModuleConfig is the typed runtime config surface each module constructor
// reads.
type ModuleConfig interface {
	ModuleConfigName() string
}

// ModuleConfigSet maps module names to their typed runtime configs.
type ModuleConfigSet map[string]ModuleConfig

// Constructor builds a Module from its typed runtime configuration. The
// configuration loader and commandline adapter parse the file before module
// constructors run.
type Constructor func(cfg ModuleConfig) (Module, error)

// Env is everything the daemon hands a module at Init time. Modules MUST
// hold a reference to the bits they need; the daemon will not pass Env
// again on subsequent dispatch calls.
//
// Modules must check optional role capabilities before using them.
type Env struct {
	monitorDispatch chan func()

	// Connections are the configured interface identities available to modules.
	Connections         []interfaceintent.Connection
	reloadedConnections atomic.Pointer[[]interfaceintent.Connection]
	// Sysctl exposes /proc/sys read+write. Writes require systemd
	// ReadWritePaths or relaxed ProtectKernelTunables; the daemon
	// surfaces EACCES with a helpful message.
	Sysctl netif.SysctlRunner
	// Log is pre-bound with module=<Name>; modules chain .With(...) for
	// per-operation context.
	Log *slog.Logger
	// Alerts is the role-shared alert manager. EvaluateAlerts callers
	// invoke Notify*/Evaluate* methods on it.
	Alerts *AlertManager
	// RequestReconcile asks the daemon to run a reconcile pass promptly
	// instead of waiting for the periodic tick. A module calls it after a
	// state change that a downstream module must act on now, for example a
	// health transition that should drive an immediate wan.routes failover.
	// The call is non-blocking and coalescing. It is nil in unit tests that
	// construct an Env without a daemon; callers must nil-check.
	RequestReconcile func(reason string)
	// LiveState is the snapshot store the management surface serves from.
	// Modules write what they just reconciled; the operational-datastore
	// provider reads it at request time. It is nil when the host does not
	// publish a management surface; writers must nil-check, and a nil
	// store costs the reconcile path nothing.
	LiveState *wanstate.Store
	// OwnedLinks contains the latest complete link reconcile result for this pass.
	OwnedLinks *OwnedLinkResults
	// OwnedAddresses contains address installation results from the current pass.
	OwnedAddresses       *OwnedAddressResults
	NPTAddresses         NPTAddressAuthority
	TunnelEndpointRoutes TunnelEndpointRoutes
	// Delegations publishes MWAN-owned DHCPv6 addresses and prefixes.
	Delegations *netif.DHCPv6PDStore
	// PrepareLocalIPv6 protects new local DHCPv6 addresses from forwarding translation before installation.
	PrepareLocalIPv6 func(context.Context, *slog.Logger, string, []netip.Addr) error
	// PrepareOwnedLink applies per-link kernel policy to a down owned link before the links module sets it up.
	PrepareOwnedLink netif.OwnedLinkPreparer
	// OwnedLinkUp lets the addresses module handle EvLinkUp events from link monitors.
	OwnedLinkUp *OwnedLinkUpHandler
	// VerifyDHCPv4 asks the named interface's DHCPv4 client to verify its lease.
	VerifyDHCPv4 *OwnedLinkUpHandler
	// ReconcileInterval is the daemon's periodic reconciliation interval.
	ReconcileInterval time.Duration
}

// ConfiguredConnections supplies the current WAN connection slice to modules
// during Init, Reconcile, and reload passes.
//
// When Controller.Reconfigure has stored reloaded connections in Env,
// ConfiguredConnections returns that latest snapshot; otherwise it returns
// the startup Env.Connections slice. Callers must treat the slice as
// read-only.
//
// For example, after a live reload adds provider link enwebpass0:
//
//	Before reload  returns the startup connection slice from network.json
//	After reload   returns the reloaded slice including enwebpass0
func (env *Env) ConfiguredConnections() []interfaceintent.Connection {
	if current := env.reloadedConnections.Load(); current != nil {
		return *current
	}

	return env.Connections
}

// OwnedLinkUpHandler stores one link-up handler. The links module starts its
// monitors in Init before a later module sets the handler in its own Init.
type OwnedLinkUpHandler struct {
	mu     sync.RWMutex
	handle func(iface string)
}

// Set is safe to call concurrently with Notify.
func (h *OwnedLinkUpHandler) Set(handle func(iface string)) {
	h.mu.Lock()
	h.handle = handle
	h.mu.Unlock()
}

// Notify ignores events until Set registers a handler.
func (h *OwnedLinkUpHandler) Notify(iface string) {
	h.mu.RLock()
	handle := h.handle
	h.mu.RUnlock()
	if handle != nil {
		handle(iface)
	}
}

// NPTEdgeRequest authorizes one separately scoped translation address.
type NPTEdgeRequest = netif.NPTEdgeRequest

// NPTEdgeRecord identifies the journaled provider edge and its verified link.
type NPTEdgeRecord = netif.NPTEdgeRecord

// ErrOwnedLinkPending lets npt retain its current translation while
// links.Reconcile republishes OwnedLinks after clearing its results.
var ErrOwnedLinkPending = errors.New("owned link result is pending")

// NPTAddressAuthority separates edge production from ordinary address
// acquisition.
type NPTAddressAuthority interface {
	Ensure(
		ctx context.Context,
		log *slog.Logger,
		req NPTEdgeRequest,
	) (NPTEdgeRecord, error)
	Recorded() []NPTEdgeRecord
	RetainDuringRecovery(record NPTEdgeRecord) bool
	Release(ctx context.Context, log *slog.Logger, records []NPTEdgeRecord) error
}

// TunnelEndpointRoutes deletes only the tunnel endpoint routes recorded in the
// address ownership journal.
type TunnelEndpointRoutes interface {
	EnsureTunnelEndpointRoute(
		ctx context.Context,
		log *slog.Logger,
		connectionID string,
		want netif.RouteSpec,
	) error
	ReleaseTunnelEndpointRoutes(ctx context.Context, log *slog.Logger, keep map[string]bool) error
}

// OwnedAddressResults shares successful exact address writes with translation
// consumers.
type OwnedAddressResults struct {
	mu        sync.RWMutex
	addresses map[string]map[string]bool
	families  map[string]map[string]bool
	routable  map[string]map[string]bool
	applied   map[string]map[string]bool
}

// Replace clears results before an address reconciliation pass.
func (s *OwnedAddressResults) Replace() {
	s.mu.Lock()
	s.addresses = make(map[string]map[string]bool)
	s.families = make(map[string]map[string]bool)
	s.routable = make(map[string]map[string]bool)
	s.applied = make(map[string]map[string]bool)
	s.mu.Unlock()
}

// Set records a verified address for one connection.
func (s *OwnedAddressResults) Set(connID, prefix string) {
	s.mu.Lock()
	if s.addresses[connID] == nil {
		s.addresses[connID] = make(map[string]bool)
	}

	s.addresses[connID][prefix] = true
	s.mu.Unlock()
}

// Has reports an address installed in the current pass.
func (s *OwnedAddressResults) Has(connID, prefix string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.addresses[connID][prefix]
}

// SetFamilyReady records verified application of every owned object in a
// family.
func (s *OwnedAddressResults) SetFamilyReady(connID, family string) {
	s.mu.Lock()
	if s.families[connID] == nil {
		s.families[connID] = make(map[string]bool)
	}

	s.families[connID][family] = true
	s.mu.Unlock()
}

// FamilyReady reports complete application in the current pass.
func (s *OwnedAddressResults) FamilyReady(id, family string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.families[id][family]
}

// SetFamilyRoutable records that a family can support routing in the current
// pass.
func (s *OwnedAddressResults) SetFamilyRoutable(connID, family string) {
	s.mu.Lock()
	if s.routable[connID] == nil {
		s.routable[connID] = make(map[string]bool)
	}

	s.routable[connID][family] = true
	s.mu.Unlock()
}

// FamilyRoutable reports whether a family can support routing in the current
// pass.
func (s *OwnedAddressResults) FamilyRoutable(connID, family string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.routable[connID][family]
}

// SetFamilyApplied records a successful kernel address and route
// reconciliation.
func (s *OwnedAddressResults) SetFamilyApplied(connID, family string) {
	s.mu.Lock()
	if s.applied[connID] == nil {
		s.applied[connID] = make(map[string]bool)
	}

	s.applied[connID][family] = true
	s.mu.Unlock()
}

// FamilyApplied reports whether the family writer succeeded in this pass.
func (s *OwnedAddressResults) FamilyApplied(id, family string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.applied[id][family]
}

// OwnedLinkResults shares verified link identities with later modules.
type OwnedLinkResults struct {
	mu      sync.RWMutex
	results map[string]netif.OwnedLinkResult
}

// Replace starts a new complete link result set.
func (s *OwnedLinkResults) Replace(results []netif.OwnedLinkResult) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.results = make(map[string]netif.OwnedLinkResult, len(results))
	for _, result := range results {
		s.results[result.ConnectionID] = result
	}
}

// Get returns the latest result for one connection.
func (s *OwnedLinkResults) Get(id string) (netif.OwnedLinkResult, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	result, ok := s.results[id]

	return result, ok
}

// registry maps module name to constructor. Populated at package init
// time from each module subpackage's init() via Register.
var (
	registryMu sync.RWMutex
	registry   = map[string]Constructor{}
)

// Register makes a module constructor available to the daemon. Each
// module package's init() should call this exactly once. Panics on
// duplicate registration so configuration errors surface at startup
// rather than silently shadowing.
func Register(name string, ctor Constructor) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[name]; exists {
		slog.Default().Error("ifmgr: duplicate module registration", "module", name)

		return
	}

	registry[name] = ctor
}

// Lookup returns a constructor by name. Returns ok=false if the module
// was never registered.
func Lookup(name string) (Constructor, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	c, ok := registry[name]

	return c, ok
}

// RegisteredNames returns a sorted list of all registered module names.
// Used by diagnostic logging at startup so operators can see what
// modules are linked into the binary.
func RegisteredNames() []string {
	registryMu.RLock()
	defer registryMu.RUnlock()

	names := make([]string, 0, len(registry))
	for n := range registry {
		names = append(names, n)
	}

	sort.Strings(names)

	return names
}
