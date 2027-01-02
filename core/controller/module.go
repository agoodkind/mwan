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

	"goodkind.io/mwan/core/interfaceintent"
	"goodkind.io/mwan/core/netstate"
	"goodkind.io/mwan/core/notify"
	"goodkind.io/mwan/core/wanstate"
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
	OnKernelEvent(ctx context.Context, log *slog.Logger, ev netstate.Event) error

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

// Env supplies runtime inputs, shared reconciliation state, and cross-module
// hooks to each controller module at Init time. Modules store references to
// the fields they need because the daemon does not pass Env again on later
// dispatch calls.
//
// Fields fall into three groups:
//  1. Daemon-supplied runtime inputs initialized before any module runs Init.
//  2. Shared reconciliation state populated by owning modules during Init.
//  3. Cross-module hooks connecting modules in role dependency order.
//
// Modules must check optional role capabilities for nil before using them.
type Env struct {
	monitorDispatch chan func()

	// Daemon-supplied runtime inputs, initialized by Controller.Run before Init.

	// Connections lists the configured interface identities at startup.
	// Modules call ConfiguredConnections so SIGHUP reloads take effect.
	Connections         []interfaceintent.Connection
	reloadedConnections atomic.Pointer[[]interfaceintent.Connection]
	// Sysctl reads and writes /proc/sys entries. Writes require systemd
	// ReadWritePaths or relaxed ProtectKernelTunables; the daemon surfaces
	// EACCES with a clear message.
	Sysctl netstate.SysctlRunner
	// StartMonitor opens a kernel interface monitor for module-owned watches.
	StartMonitor MonitorFactory
	// NftWatcher observes nftables table and chain deletions.
	NftWatcher NftWatcher
	// Log is pre-bound with module=<Name>; modules chain .With(...) for
	// per-operation context.
	Log *slog.Logger
	// Alerts is the role-shared notifier. Modules call Notify, Resolve, and
	// Active directly on it.
	Alerts notify.Notifier
	// RequestReconcile asks Controller.Run to run a reconcile pass promptly
	// instead of waiting for the periodic tick. The call is non-blocking and
	// coalesces concurrent requests. It is nil in unit tests that construct an
	// Env without a running controller; callers must nil-check.
	RequestReconcile func(reason string)
	// LiveState is the concurrent snapshot store that the management surface
	// and cross-service listeners read. The standalone health service writes
	// verdicts and publishes generic per-family health transitions here;
	// addresses subscribes and filters for IPv4 unhealthy transitions to
	// re-verify DHCPv4 leases. Writers must nil-check when no management
	// surface is active.
	LiveState *wanstate.Store
	// ReconcileInterval is the periodic reconciliation interval of the daemon.
	ReconcileInterval time.Duration

	// Shared reconciliation state, populated by owning modules during Init.

	// OwnedLinks stores the latest complete link reconcile result for this
	// pass. Set by links during Init and read by downstream modules.
	OwnedLinks *OwnedLinkResults
	// OwnedAddresses stores address installation results from the current
	// pass. Set by addresses during Init and read by routing and translation
	// modules.
	OwnedAddresses *OwnedAddressResults
	// Delegations publishes MWAN-owned DHCPv6 addresses and delegated prefixes.
	// Set by addresses during Init and read by downstream IPv6 consumers.
	Delegations *netstate.DHCPv6PDStore

	// Cross-module hooks connecting modules in role dependency order.

	// PrepareOwnedLink applies per-link kernel policy (such as accept_ra
	// sysctls) to a down owned link before links sets it up. Set by
	// autoconfiguration during Init and called by links during Reconcile.
	PrepareOwnedLink netstate.OwnedLinkPreparer
	// PrepareLocalIPv6 exempts local DHCPv6 addresses from kernel NPTv6 eBPF
	// translation before addresses installs them on the interface. Set by npt
	// during Init and called by addresses before installing IPv6 addresses.
	// IPv4 has no matching hook because kernel NPTv6 eBPF translation applies
	// only to IPv6 prefixes.
	PrepareLocalIPv6 func(context.Context, *slog.Logger, string, []netip.Addr) error
	// OnLinkReady notifies addresses when an owned link returns to up or a
	// bridge uplink returns. Allocated by Controller.Run, set by addresses
	// during Init, and called by links from its monitor callbacks. One handler
	// wakes both IPv4 DHCPv4 lease verification and IPv6 DHCPv6 renewal
	// symmetrically.
	OnLinkReady *LinkReadyHandler
	// NPTAddresses coordinates separately scoped NPTv6 provider edge
	// addresses. Set by addresses during Init and called by npt during
	// Reconcile to ensure and release translation addresses.
	NPTAddresses NPTAddressAuthority
	// TunnelEndpointRoutes manages journaled tunnel endpoint routes so only
	// MWAN-owned routes are deleted on cleanup. Set by addresses during Init
	// and called by tunnel modules during Reconcile.
	TunnelEndpointRoutes TunnelEndpointRoutes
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

// LinkReadyHandler stores one link-readiness callback shared between the links
// and addresses modules. Controller.Run allocates it before Init so links can
// start monitors in Init before addresses registers its handler in its own
// Init.
type LinkReadyHandler struct {
	mu     sync.RWMutex
	handle func(iface string)
}

// Set stores the link-readiness callback concurrently with Notify calls.
//
// The addresses module calls Set during Init after the links module has
// started monitors, replacing any previous callback under the write lock.
//
// Example:
//
//	Input:  addresses registers its link-ready callback during Init
//	Output: subsequent link-return events verify DHCPv4 and wake DHCPv6 on enwan0
func (h *LinkReadyHandler) Set(handle func(iface string)) {
	h.mu.Lock()
	h.handle = handle
	h.mu.Unlock()
}

// Notify invokes the registered link-readiness callback for iface.
//
// It reads the stored callback under a read lock and skips dispatch when Set
// has not registered a handler yet.
//
// Example:
//
//	Input:  links monitor observes carrier return on interface enwan0
//	Output: registered addresses handler wakes IPv4 and IPv6 clients on enwan0
func (h *LinkReadyHandler) Notify(iface string) {
	h.mu.RLock()
	handle := h.handle
	h.mu.RUnlock()
	if handle != nil {
		handle(iface)
	}
}

// NPTEdgeRequest authorizes one separately scoped translation address.
type NPTEdgeRequest = netstate.NPTEdgeRequest

// NPTEdgeRecord identifies the journaled provider edge and its verified link.
type NPTEdgeRecord = netstate.NPTEdgeRecord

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
		want netstate.RouteSpec,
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
//	Input:  enwan0 verifies static address 203.0.113.2/24 on the link
//	Output: Has returns true for enwan0 and 203.0.113.2/24 this pass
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
//	Input:  consumer checks 203.0.113.2/24 for connection enwan0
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
//	Input:  enwan0 verifies all IPv6 addresses and active DHCPv6 leases
//	Output: FamilyReady returns true for enwan0 and "ipv6" this pass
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
//	Input:  wan.routes checks whether enwan0 IPv6 is ready to route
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
//	Input:  enwan0 has a valid lease and at least one verified IPv6 address
//	Output: FamilyRoutable returns true for enwan0 and "ipv6" this pass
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
//	Input:  consumer checks routing eligibility for enwan0 IPv6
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
//	Input:  addresses writer applies IPv6 addresses for enwan0 cleanly
//	Output: FamilyApplied returns true for enwan0 and "ipv6" this pass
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
//	Input:  npt checks whether addresses applied IPv6 state on enwan0
//	Output: returns true after the writer finishes without errors
func (s *OwnedAddressResults) FamilyApplied(id, family string) bool {
	s.mu.RLock()
	defer s.mu.RUnlock()

	return s.applied[id][family]
}

// OwnedLinkResults shares verified link identities with later modules.
type OwnedLinkResults struct {
	mu      sync.RWMutex
	results map[string]netstate.OwnedLinkResult
}

// Replace installs a new complete map of link reconciliation results.
//
// It indexes results by ConnectionID under the write lock so consumers read
// an atomic snapshot of the latest pass.
//
// Example:
//
//	Input:  links module finishes reconciling enwan0 and enwebpass0
//	Output: Get serves the updated status for both connections
func (s *OwnedLinkResults) Replace(results []netstate.OwnedLinkResult) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.results = make(map[string]netstate.OwnedLinkResult, len(results))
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
//	Input:  addresses module looks up link status for connection enwan0
//	Output: returns the OwnedLinkResult and true when links published it
func (s *OwnedLinkResults) Get(id string) (netstate.OwnedLinkResult, bool) {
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
