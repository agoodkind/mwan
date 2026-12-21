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
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

// Module defines one feature that the controller daemon manages. The WAN role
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
	// Alerts is the role-shared notifier. EvaluateAlerts callers invoke
	// Notify, Resolve, and Active directly on it.
	Alerts notify.Notifier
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
// When Controller.Reconfigure stores reloaded connections in Env, it returns
// that latest snapshot; otherwise it returns startup Env.Connections.
// Callers must treat the returned slice as read-only.
//
// Example:
//
//	Before reload: returns the startup connection slice from network.json
//	After reload:  returns the reloaded slice including enwebpass0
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

// Set stores the link-up handler concurrently with Notify calls.
//
// Modules call Set during Init after the links module has started monitors,
// replacing any previous handler under the write lock.
//
// Example:
//
//	Input:  addresses module registers its link-up callback during Init
//	Output: subsequent link-up events invoke that callback for enatt0
func (h *OwnedLinkUpHandler) Set(handle func(iface string)) {
	h.mu.Lock()
	h.handle = handle
	h.mu.Unlock()
}

// Notify invokes the registered link-up handler for iface.
//
// It reads the stored callback under a read lock and skips dispatch when Set
// has not registered a handler yet.
//
// Example:
//
//	Input:  links monitor observes carrier up on interface enatt0
//	Output: registered addresses handler wakes DHCPv6 on enatt0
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

// Replace clears every stored result map before an address reconcile pass.
//
// It allocates fresh empty maps under the write lock so consumers do not see
// stale readiness flags from a previous pass.
//
// Example:
//
//	Input:  addresses module starts a new reconciliation pass
//	Output: previous address and family readiness entries are cleared
func (s *OwnedAddressResults) Replace() {
	s.mu.Lock()
	s.addresses = make(map[string]map[string]bool)
	s.families = make(map[string]map[string]bool)
	s.routable = make(map[string]map[string]bool)
	s.applied = make(map[string]map[string]bool)
	s.mu.Unlock()
}

// Set records a verified address prefix for connID.
//
// It initializes the inner map for connID when absent and stores true for
// prefix under the write lock.
//
// Example:
//
//	Input:  enatt0 verifies static address 203.0.113.2/24 on the link
//	Output: Has returns true for enatt0 and 203.0.113.2/24 this pass
func (s *OwnedAddressResults) Set(connID, prefix string) {
	s.mu.Lock()
	if s.addresses[connID] == nil {
		s.addresses[connID] = make(map[string]bool)
	}

	s.addresses[connID][prefix] = true
	s.mu.Unlock()
}

// Has reports whether prefix was recorded for connID this pass.
//
// It reads the nested address map under a read lock and returns false when
// connID or prefix is absent.
//
// Example:
//
//	Input:  consumer checks 203.0.113.2/24 for connection enatt0
//	Output: returns true when addresses module verified it this pass
func (s *OwnedAddressResults) Has(connID, prefix string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.addresses[connID][prefix]
}

// SetFamilyReady records complete application for connID and family.
//
// It initializes the inner family map when absent and marks family ready
// under the write lock.
//
// Example:
//
//	Input:  enatt0 verifies all IPv6 addresses and active DHCPv6 leases
//	Output: FamilyReady returns true for enatt0 and "ipv6" this pass
func (s *OwnedAddressResults) SetFamilyReady(connID, family string) {
	s.mu.Lock()
	if s.families[connID] == nil {
		s.families[connID] = make(map[string]bool)
	}

	s.families[connID][family] = true
	s.mu.Unlock()
}

// FamilyReady reports whether connID and family finished cleanly this pass.
//
// It reads the family readiness map under a read lock and returns false when
// either key is absent.
//
// Example:
//
//	Input:  wan.routes checks whether enatt0 IPv6 is ready to route
//	Output: returns true only when every owned IPv6 object succeeded
func (s *OwnedAddressResults) FamilyReady(id, family string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.families[id][family]
}

// SetFamilyRoutable records that connID and family can support routing.
//
// It initializes the inner routable map when absent and marks family
// routable under the write lock.
//
// Example:
//
//	Input:  enatt0 has a valid lease and at least one verified IPv6 address
//	Output: FamilyRoutable returns true for enatt0 and "ipv6" this pass
func (s *OwnedAddressResults) SetFamilyRoutable(connID, family string) {
	s.mu.Lock()
	if s.routable[connID] == nil {
		s.routable[connID] = make(map[string]bool)
	}

	s.routable[connID][family] = true
	s.mu.Unlock()
}

// FamilyRoutable reports whether connID and family can route this pass.
//
// It reads the routable map under a read lock and returns false when either
// key is absent.
//
// Example:
//
//	Input:  consumer checks routing eligibility for enatt0 IPv6
//	Output: returns true when lease and verified addresses permit routing
func (s *OwnedAddressResults) FamilyRoutable(connID, family string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.routable[connID][family]
}

// SetFamilyApplied records a successful writer pass for connID and family.
//
// It initializes the inner applied map when absent and stores true for
// family under the write lock.
//
// Example:
//
//	Input:  addresses writer applies IPv6 addresses for enatt0 cleanly
//	Output: FamilyApplied returns true for enatt0 and "ipv6" this pass
func (s *OwnedAddressResults) SetFamilyApplied(connID, family string) {
	s.mu.Lock()
	if s.applied[connID] == nil {
		s.applied[connID] = make(map[string]bool)
	}

	s.applied[connID][family] = true
	s.mu.Unlock()
}

// FamilyApplied reports whether the writer succeeded for id and family.
//
// It reads the applied map under a read lock and returns false when either
// key is absent.
//
// Example:
//
//	Input:  npt checks whether addresses applied IPv6 state on enatt0
//	Output: returns true after the writer finishes without errors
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

// Replace installs a new complete map of link reconciliation results.
//
// It indexes results by ConnectionID under the write lock so consumers read
// an atomic snapshot of the latest pass.
//
// Example:
//
//	Input:  links module finishes reconciling enatt0 and enwebpass0
//	Output: Get serves the updated status for both connections
func (s *OwnedLinkResults) Replace(results []netif.OwnedLinkResult) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.results = make(map[string]netif.OwnedLinkResult, len(results))
	for _, result := range results {
		s.results[result.ConnectionID] = result
	}
}

// Get returns the latest link reconciliation result for id.
//
// It reads the result map under a read lock and reports false when id is not
// present in the latest snapshot.
//
// Example:
//
//	Input:  addresses module looks up link status for connection enatt0
//	Output: returns the OwnedLinkResult and true when links published it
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

// Register stores a module constructor in the global registry.
//
// Each module package calls Register once from init. Duplicate names log an
// error and keep the first constructor instead of overwriting it.
//
// Example:
//
//	Input:  links package init registers name "links" with its constructor
//	Output: Lookup returns that constructor during Controller.New
func Register(name string, ctor Constructor) {
	registryMu.Lock()
	defer registryMu.Unlock()
	if _, exists := registry[name]; exists {
		slog.Default().Error("controller: duplicate module registration", "module", name)

		return
	}

	registry[name] = ctor
}

// Lookup returns the registered constructor for name.
//
// It reads the registry map under a read lock and returns false when name
// was never registered.
//
// Example:
//
//	Input:  Controller.New queries constructor for "firewall"
//	Output: returns firewall constructor function and true
func Lookup(name string) (Constructor, bool) {
	registryMu.RLock()
	defer registryMu.RUnlock()
	c, ok := registry[name]

	return c, ok
}

// RegisteredNames returns a sorted slice of registered module names.
//
// Startup diagnostics log this slice so operators can confirm which modules
// are linked into the daemon binary.
//
// Example:
//
//	Input:  Controller.New logs available modules during startup
//	Output: sorted slice such as ["addresses", "firewall", "links"]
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
