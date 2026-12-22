// Package npt configures RFC 6296 prefix translation and explicit IPv6 address
// mappings. Each WAN resolves its configured or delegated external prefix.
package npt

import (
	"context"
	"errors"
	"fmt"
	"hash/fnv"
	"log/slog"
	"maps"
	"net/netip"
	"slices"
	"time"

	"github.com/google/nftables"
	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/controller/modules/npt/bpf"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/notify"
	"goodkind.io/mwan/daemon/internal/nptpolicy"
	"goodkind.io/mwan/daemon/internal/pd"
)

const (
	moduleName         = "npt"
	alertKindPDMissing = "npt_pd_missing"
	pairIDMask         = 0xffff
)

var (
	errWANIDRequired        = errors.New("npt: WAN connection ID is required")
	errWANIfaceRequired     = errors.New("npt: WAN iface is required")
	errDuplicateWANIface    = errors.New("npt: duplicate WAN iface")
	errIPv6AddressesPending = errors.New(
		"npt: IPv6 addresses are not ready; retaining current translation",
	)
	errNoExternalPrefixForPrep = errors.New(
		"npt: WAN has no external prefix for local IPv6 preparation",
	)
	errInvalidLocalIPv6   = errors.New("npt: invalid local IPv6 address")
	errCollidingPairIDs   = errors.New("npt: WANs have colliding prefix-pair IDs")
	errMissingNPTv6Policy = errors.New("npt: WAN has no NPTv6 policy")
	errDelegatedTooLong   = errors.New("npt: delegated prefix is longer than required")
	errInvalidConfigType  = errors.New("npt: invalid config type")
)

type listAddrsFunc func(context.Context, *slog.Logger, string) ([]netif.CurrentAddr, error)

// WAN is one provider and its configured IPv6 translation policy.
type WAN struct {
	controller.WANRef

	Owned         bool
	TranslationV4 *config.IPv4Translation
	Translation   *config.IPv6Translation
}

func (w WAN) expectsDelegation() bool {
	return w.Translation != nil && w.Translation.Mode == config.TranslationNPTv6 &&
		w.Translation.NPT != nil && w.Translation.NPT.ExternalSource == config.PrefixDelegated
}

// Config supplies WAN translation policies and the internal interface.
type Config struct {
	InternalInterfaces []string
	InternalNetworksV4 []string
	WANs               []WAN
}

// ModuleConfigName returns the registry key for this module config block.
//
// Controller reads this key when matching Config entries in ModuleConfigs
// during daemon startup and reload.
//
// Example:
//
//	Input:  moduleconfig.Build stores npt.Config in the module set
//	Output: returns "npt" as the registry key
func (Config) ModuleConfigName() string { return moduleName }

// Module configures prefix translation and edge address exceptions for WANs.
type Module struct {
	controller.BaseModule

	cfg          Config
	stopMonitors context.CancelFunc

	// Injectable seams (real implementations wired at Init when nil).
	src             pd.Source
	listAddrs       listAddrsFunc
	apply           applier
	preparePolicies func(context.Context, *slog.Logger, map[string]nptpolicy.PrefixPair) (
		[]bpf.InterfacePolicy,
		error,
	)
	translator interface {
		Reconcile(policies []bpf.InterfacePolicy) ([]bpf.AttachmentState, error)
	}

	// pdMissing records which WAN ifaces had no delegated prefix on the last
	// reconcile, read by EvaluateAlerts. Guarded by the embedded mutex.
	pdMissing   map[string]bool
	activePairs map[string]nptpolicy.PrefixPair
	activeRules map[string][]natRule
}

// New builds the NPTv6 module from its typed
// Config entry.
//
// Callstack: start > controller > [npt]
//
// Called by:
//
//	Controller.New -> Lookup (loop.go)
//
// Calls:
//   - controller.NewBaseModule (in controller)
//
// What it does:
//  1. Uses empty settings when cfg is nil, or
//     validates a typed Config value.
//  2. Rejects any other config type and returns
//     a Module ready for startup Init.
//
// Example:
//
//	With Config for delegated WAN enwebpass0, New
//	returns an npt Module ready for startup Init.
func New(cfg controller.ModuleConfig) (*Module, error) {
	nptCfg := Config{
		InternalInterfaces: nil,
		InternalNetworksV4: nil,
		WANs:               nil,
	}

	if cfg != nil {
		typedConfig, ok := cfg.(Config)
		if !ok {
			slog.Warn("npt: unexpected config type", "type", fmt.Sprintf("%T", cfg))

			return nil, fmt.Errorf("%w: %T", errInvalidConfigType, cfg)
		}

		nptCfg = typedConfig
	}

	return &Module{
		stopMonitors:    nil,
		BaseModule:      controller.NewBaseModule(moduleName),
		cfg:             nptCfg,
		src:             nil,
		listAddrs:       nil,
		apply:           nil,
		preparePolicies: nil,
		translator:      nil,
		pdMissing:       nil,
		activePairs:     nil,
		activeRules:     nil,
	}, nil
}

// Reconfigure validates replacement NPT settings
// and updates link monitors when WANs change.
//
// Callstack: reload > controller > [npt]
//
// Called by:
//
//	Controller.Reconfigure -> configureModules
//	(loop.go)
//
// Calls:
//   - validateWANs (npt.go)
//   - watchedIfaces (npt.go)
//   - startMonitors (npt.go)
//
// What it does:
//  1. Rejects wrong config types or invalid WAN
//     definitions before changing active state.
//  2. Replaces m.cfg under lock.
//  3. Restarts interface monitors if the watched
//     interface list changed.
//
// Example:
//
//	Switching a delegated WAN from wan0 to wan1
//	stops the wan0 monitor and starts one on wan1.
func (m *Module) Reconfigure(ctx context.Context, settings controller.ModuleConfig) error {
	cfg, ok := settings.(Config)
	if !ok {
		m.Log.ErrorContext(
			ctx,
			"invalid module settings",
			"err",
			controller.ErrReloadSettings,
			"type",
			fmt.Sprintf("%T", settings),
		)

		return fmt.Errorf("%w: npt received %T", controller.ErrReloadSettings, settings)
	}

	m.Lock()
	defer m.Unlock()
	previous := watchedIfaces(m.cfg)
	if err := validateWANs(cfg.WANs); err != nil {
		return err
	}

	m.cfg = cfg
	if !slices.Equal(previous, watchedIfaces(cfg)) {
		m.stopMonitors()
		m.startMonitors(ctx)
	}

	return nil
}

// Init loads the eBPF NPTv6 translator and
// starts link and nftables watchers on startup.
//
// Callstack: start > controller > [npt] > bpf
//
// Called by:
//
//	Controller.Run -> initModules (loop.go)
//
// Calls:
//   - parse (npt.go)
//   - pd.NewAssignmentSource (in pd)
//   - newNFTApplier (applier.go)
//   - bpf.New (in bpf)
//   - startMonitors (npt.go)
//   - controller.WatchNFTChanges (nftwatch.go)
//
// What it does:
//  1. Returns ErrModuleDisabled when WANs and
//     recorded edge receipts are both empty.
//  2. Wires prefix delegation, nftables applier,
//     eBPF translator, and env.PrepareLocalIPv6.
//  3. Starts address and nftables monitors.
//
// Example:
//
//	If an edge receipt stays on disk, Init keeps
//	npt enabled so Reconcile can clean it up.
func (m *Module) Init(ctx context.Context, env *controller.Env) error {
	log := m.InitBase(env, "module", moduleName)
	log.InfoContext(ctx, "npt: Init", "wan_count", len(m.cfg.WANs))

	if len(m.cfg.WANs) == 0 && (env.NPTAddresses == nil || len(env.NPTAddresses.Recorded()) == 0) {
		log.WarnContext(ctx, "npt: no WAN config; disabling module")

		return fmt.Errorf("%w: npt: no [daemon.wan] WANs", controller.ErrModuleDisabled)
	}

	if err := m.parse(); err != nil {
		log.WarnContext(ctx, "npt: config parse failed", "err", err)

		return err
	}

	if m.src == nil {
		m.src = pd.NewAssignmentSource(env.ConfiguredConnections, env.Delegations, pd.New(env.Log))
	}

	if m.apply == nil {
		m.apply = newNFTApplier()
	}

	if m.translator == nil {
		translator, err := bpf.New()
		if err != nil {
			log.ErrorContext(ctx, "npt: load prefix translator failed", "err", err)

			return fmt.Errorf("load NPTv6 translator: %w", err)
		}

		m.translator = translator
	}

	if m.listAddrs == nil {
		m.listAddrs = netif.ListAddrs
	}

	if m.preparePolicies == nil {
		m.preparePolicies = func(
			ctx context.Context,
			log *slog.Logger,
			pairs map[string]nptpolicy.PrefixPair,
		) ([]bpf.InterfacePolicy, error) {
			plan, err := m.interfacePolicies(ctx, log, pairs)

			return plan.policies, err
		}
	}

	env.PrepareLocalIPv6 = m.prepareLocalIPv6

	m.startMonitors(ctx)

	// The watcher requests reconciliation after table or chain deletion.
	// The applier recreates missing structures and rules.
	// The recover keeps a monitor panic from taking down the daemon.
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				log.ErrorContext(ctx, "npt: nft-watch panicked", "err", fmt.Sprint(recovered))
			}
		}()
		controller.WatchNFTChanges(
			ctx,
			log,
			controller.NFTWatchConfig{
				Name:       moduleName,
				MatchTable: isNATTable,
				RetryDelay: 0,
				OnMatch: func(event *nftables.MonitorEvent) {
					log.InfoContext(
						ctx,
						"npt: ip6 "+NATTableName+" table changed",
						"event_type",
						int(event.Type),
					)
					if m.Env != nil && m.Env.RequestReconcile != nil {
						m.Env.RequestReconcile("npt: ip6 " + NATTableName + " table change")
					}
				},
			},
		)
	}()

	return nil
}

// isNATTable reports whether table belongs to the IPv6 NPT module.
func isNATTable(table *nftables.Table) bool {
	return table != nil &&
		table.Family == nftables.TableFamilyIPv6 &&
		table.Name == NATTableName
}

// Reconcile resolves external prefixes and
// applies nftables and eBPF NPTv6 translation.
//
// Callstack: loop > reconcile > [npt] > bpf
//
// Called by:
//
//	Controller.runLoop -> reconcileAll (loop.go)
//	Module.onMonitorEvent (npt.go)
//
// Calls:
//   - checkUnappliedWANs (npt.go)
//   - selectTranslation (intent.go)
//   - interfacePolicies (npt.go)
//   - beginPolicyChange (policy_state.go)
//   - apply.Apply (applier.go)
//   - reconcileTranslator (translation.go)
//   - releaseObsoleteEdges (edge_release.go)
//   - publishLiveState (translation.go)
//
// What it does:
//  1. Verifies owned IPv6 addresses are applied
//     and selects prefixes and edge exceptions.
//  2. Applies nftables rules, falling back via
//     handleNATApplyFailure if apply fails.
//  3. Syncs eBPF policies, releases obsolete
//     edge receipts, and updates LiveState.
//
// Example:
//
//	When enwebpass0 receives a new delegated
//	prefix, Reconcile updates BPF and nftables.
func (m *Module) Reconcile(ctx context.Context, log *slog.Logger) error {
	m.Lock()
	defer m.Unlock()

	log = log.With("op", "reconcile")
	if err := m.checkUnappliedWANs(); err != nil {
		return err
	}

	plan, reconcileErr := m.selectTranslation(ctx, log)
	m.pdMissing = plan.missing
	translation, policyErr := m.interfacePolicies(ctx, log, plan.pairs)
	if policyErr != nil && translation.policies == nil {
		return errors.Join(reconcileErr, policyErr)
	}

	changed, finish, guardErr := m.beginPolicyChange(ctx, log, plan.pairs)
	if guardErr != nil {
		return guardErr
	}

	published := false
	defer m.finishPolicyChange(changed, finish, &published)
	applyErr := m.apply.Apply(ctx, log, plan.ruleset)
	if applyErr != nil {
		log.WarnContext(ctx, "IPv6 translation rules did not apply", "err", applyErr)
		published = true

		recoveryErr := m.handleNATApplyFailure(
			ctx,
			log,
			plan.external,
			plan.ruleset,
			plan.pairs,
			applyErr,
		)

		return errors.Join(reconcileErr, recoveryErr)
	}

	m.activeRules = plan.rules

	bpfReady, nativeReady, desiredPolicies, policyErr := m.reconcileTranslator(
		ctx,
		log,
		plan.pairs,
		translation,
		policyErr,
	)
	reconcileErr = errors.Join(reconcileErr, policyErr)
	if err := m.releaseObsoleteEdges(
		ctx,
		log,
		plan.addresses,
		bpfReady,
		desiredPolicies,
		plan.mappings,
		plan.ruleset,
	); err != nil {
		reconcileErr = errors.Join(reconcileErr, err)
	}

	reconcileErr = errors.Join(
		reconcileErr,
		m.publishLiveState(
			ctx,
			log,
			plan.external,
			plan.ruleset,
			true,
			bpfReady,
			nativeReady,
			plan.pairs,
		),
	)
	published = true

	return reconcileErr
}

// EvaluateAlerts warns for any WAN expecting a
// delegated prefix that lacked one last pass.
//
// Callstack: loop > alerts > [npt] > notify
//
// Called by:
//
//	Controller.runLoop -> evaluateAlertsAll
//	(loop.go)
//
// Calls:
//   - Alerts.Active / Alerts.Resolve (in notify)
//   - Alerts.Notify (in notify)
//
// What it does:
//  1. Snapshots the missing-prefix map from the
//     latest reconcile pass.
//  2. Clears active alerts for WANs that no
//     longer expect prefix delegation.
//  3. Notifies missing delegations and resolves
//     alerts once a prefix is restored.
//
// Example:
//
//	When enwebpass0 loses its delegated prefix,
//	EvaluateAlerts sends a warning and clears it
//	after the prefix returns.
func (m *Module) EvaluateAlerts(ctx context.Context, _ *slog.Logger, now time.Time) {
	if m.Env == nil || m.Env.Alerts == nil {
		return
	}

	m.Lock()
	missing := make(map[string]bool, len(m.pdMissing))
	maps.Copy(missing, m.pdMissing)
	m.Unlock()

	for _, wan := range m.cfg.WANs {
		fields := []slog.Attr{slog.String("wan", wan.Key()), slog.String("iface", wan.Iface)}
		if !wan.expectsDelegation() {
			// The configuration names no translation prefix for this provider,
			// so a missing delegation is its steady state rather than a fault,
			// and alerting on it would leave a warning that can never clear.
			// Still clear an alert already active for it: a WAN that lost its
			// npt-prefix mid-run, after an alert fired under the prior
			// configuration, must not carry that alert forever. The Active
			// guard keeps a provider that never alarmed from emitting a
			// spurious recovery.
			if m.Env.Alerts.Active(alertKindPDMissing, wan.Iface) {
				m.Env.Alerts.Resolve(
					ctx,
					alertKindPDMissing,
					wan.Iface,
					"npt: delegation no longer expected",
					fields...,
				)
			}

			continue
		}

		if missing[wan.Iface] {
			m.Env.Alerts.Notify(
				ctx,
				notify.Event{
					Now:     now,
					Level:   slog.LevelWarn,
					Kind:    alertKindPDMissing,
					Key:     wan.Iface,
					Message: "npt: no delegated prefix for WAN",
					Fields:  fields,
				},
			)

			continue
		}

		m.Env.Alerts.Resolve(
			ctx,
			alertKindPDMissing,
			wan.Iface,
			"npt: delegated prefix restored",
			fields...,
		)
	}
}

func (m *Module) parse() error {
	return validateWANs(m.cfg.WANs)
}

func validateWANs(wans []WAN) error {
	seen := make(map[string]bool, len(wans))
	for idx, wan := range wans {
		if wan.Key() == "" {
			slog.Warn("npt: WAN identifier missing", "index", idx)

			return fmt.Errorf("wan[%d]: %w", idx, errWANIDRequired)
		}

		if wan.Iface == "" {
			slog.Warn("npt: WAN interface missing", "index", idx, "wan", wan.Key())

			return fmt.Errorf("wan[%d] (%s): %w", idx, wan.Key(), errWANIfaceRequired)
		}

		if seen[wan.Iface] {
			slog.Warn("npt: duplicate WAN interface", "index", idx, "iface", wan.Iface)

			return fmt.Errorf("wan[%d] %q: %w", idx, wan.Iface, errDuplicateWANIface)
		}

		seen[wan.Iface] = true
	}

	return nil
}

func (m *Module) checkUnappliedWANs() error {
	for _, wan := range m.cfg.WANs {
		if !m.addressesNotApplied(wan) {
			continue
		}

		previous, known := m.activeRules[wan.Key()]
		_, hasPair := m.activePairs[wan.Key()]
		if !known || (len(previous) != 0 && !hasPair) {
			slog.Warn("npt: IPv6 addresses pending", "wan", wan.Key())

			return fmt.Errorf("%s: %w", wan.Key(), errIPv6AddressesPending)
		}
	}

	return nil
}

func (m *Module) addressesNotApplied(wan WAN) bool {
	return wan.Owned && wan.Translation != nil && wan.Translation.Mode == config.TranslationNPTv6 &&
		(m.Env == nil || m.Env.OwnedAddresses == nil || !m.Env.OwnedAddresses.FamilyApplied(
			wan.Key(),
			"ipv6",
		))
}

// prepareLocalIPv6 installs eBPF exceptions for
// local IPv6 addresses before they are added.
//
// Callstack: addresses > family > [npt prep] > bpf
//
// Called by:
//
//	addresses.Module.prepareLocalIPv6
//	(addresses.go)
//
// Calls:
//   - preparationPairs (npt.go)
//   - preparePolicies (npt.go)
//   - beginPolicyChange (policy_state.go)
//   - translator.Reconcile (in bpf)
//   - publishPreparedPolicy (policy_state.go)
//
// What it does:
//  1. Skips interfaces without owned NPTv6.
//  2. Builds prefix pairs that include pending
//     local IPv6 address exceptions.
//  3. Reconciles the eBPF translator and records
//     the prepared policy state.
func (m *Module) prepareLocalIPv6(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	local []netip.Addr,
) error {
	m.Lock()
	defer m.Unlock()

	if len(local) == 0 || !m.ownsTranslatedIface(iface) {
		return nil
	}

	pairs, err := m.preparationPairs(ctx, log, iface, local)
	if err != nil {
		return err
	}

	policies, err := m.preparePolicies(ctx, log, pairs)
	if err != nil {
		return err
	}

	changed, finish, err := m.beginPolicyChange(ctx, log, pairs)
	if err != nil {
		return err
	}

	published := false
	defer m.finishPolicyChange(changed, finish, &published)
	if _, err := m.translator.Reconcile(policies); err != nil {
		log.ErrorContext(ctx, "npt: prepare NPTv6 exceptions failed", "iface", iface, "err", err)

		return fmt.Errorf("prepare NPTv6 exceptions: %w", err)
	}

	m.activePairs = maps.Clone(pairs)
	m.publishPreparedPolicy(iface, pairs, changed)
	published = true

	return nil
}

func (m *Module) ownsTranslatedIface(iface string) bool {
	for _, wan := range m.cfg.WANs {
		if wan.Iface == iface && wan.Owned && wan.Translation != nil &&
			wan.Translation.Mode == config.TranslationNPTv6 {
			return true
		}
	}

	return false
}

func (m *Module) preparationPairs(
	ctx context.Context,
	log *slog.Logger,
	iface string,
	local []netip.Addr,
) (map[string]nptpolicy.PrefixPair, error) {
	pairs := make(map[string]nptpolicy.PrefixPair, len(m.cfg.WANs))
	for _, wan := range m.cfg.WANs {
		if previous, ok := m.activePairs[wan.Key()]; ok && wan.Iface != iface {
			pairs[wan.Key()] = previous

			continue
		}

		built, present, err := m.buildWANDesired(ctx, log, wan)
		if err != nil {
			return nil, err
		}

		if !present {
			if wan.Iface == iface {
				return nil, fmt.Errorf("%s: %w", wan.Key(), errNoExternalPrefixForPrep)
			}

			if previous, ok := m.activePairs[wan.Key()]; ok {
				pairs[wan.Key()] = previous
			}

			continue
		}

		pair := built.pair
		if wan.Iface == iface {
			pair, err = addPendingExceptions(pair, local)
			if err != nil {
				return nil, err
			}

			if err := nptpolicy.ValidatePair(pair); err != nil {
				log.ErrorContext(
					ctx,
					"npt: local IPv6 exception validation failed",
					"wan",
					wan.Key(),
					"err",
					err,
				)

				return nil, fmt.Errorf("npt: %s local IPv6 preparation: %w", wan.Key(), err)
			}
		}

		pairs[wan.Key()] = pair
	}

	return pairs, nil
}

func addPendingExceptions(
	pair nptpolicy.PrefixPair,
	local []netip.Addr,
) (nptpolicy.PrefixPair, error) {
	for _, address := range local {
		if !address.Is6() || address.Is4In6() || !address.IsGlobalUnicast() {
			slog.Warn("npt: invalid local IPv6 address", "address", address)

			return pair, fmt.Errorf("%w: %s", errInvalidLocalIPv6, address)
		}

		if pair.External.Contains(address) {
			pair.DestinationExceptions = appendUnique(pair.DestinationExceptions, address)
		}

		if pair.Internal.Contains(address) {
			pair.SourceExceptions = appendUnique(pair.SourceExceptions, address)
		}
	}

	return pair, nil
}

type translatorPlan struct {
	policies        []bpf.InterfacePolicy
	wanIndices      map[string]int
	internalIndices []int
}

func (m *Module) interfacePolicies(
	ctx context.Context,
	log *slog.Logger,
	pairs map[string]nptpolicy.PrefixPair,
) (translatorPlan, error) {
	var plan translatorPlan
	if len(pairs) == 0 && len(m.activePairs) == 0 {
		return plan, nil
	}

	var internalPairs []nptpolicy.PrefixPair

	for _, iface := range m.cfg.InternalInterfaces {
		link, err := netlink.LinkByName(iface)
		if err != nil {
			log.ErrorContext(ctx, "read NPT internal interface", "iface", iface, "err", err)

			return plan, fmt.Errorf("read NPT internal interface %s: %w", iface, err)
		}

		plan.internalIndices = append(plan.internalIndices, link.Attrs().Index)
	}

	plan.policies = make([]bpf.InterfacePolicy, 0, len(pairs)+len(plan.internalIndices))
	plan.wanIndices = make(map[string]int, len(pairs))
	identities := make(map[uint16]string, len(pairs))

	var failures error

	for _, wan := range m.cfg.WANs {
		pair, configured := pairs[wan.Key()]
		if !configured {
			continue
		}

		if previous, duplicate := identities[pair.ID]; duplicate {
			failures = errors.Join(
				failures,
				fmt.Errorf("%s and %s: %w", previous, wan.Key(), errCollidingPairIDs),
			)

			continue
		}

		identities[pair.ID] = wan.Key()

		link, err := netlink.LinkByName(wan.Iface)
		if err != nil {
			failures = errors.Join(
				failures,
				fmt.Errorf("npt: WAN interface %s: %w", wan.Iface, err),
			)

			continue
		}

		plan.wanIndices[wan.Key()] = link.Attrs().Index
		plan.policies = append(
			plan.policies,
			bpf.InterfacePolicy{
				IfIndex:  link.Attrs().Index,
				Internal: false,
				Pairs:    []nptpolicy.PrefixPair{pair},
			},
		)
		internalPairs = append(internalPairs, pair)
	}

	for _, index := range plan.internalIndices {
		plan.policies = append(
			plan.policies,
			bpf.InterfacePolicy{IfIndex: index, Internal: true, Pairs: internalPairs},
		)
	}

	return plan, failures
}

type wanDesired struct {
	rules          []natRule
	mappings       []resolvedAddressMapping
	pair           nptpolicy.PrefixPair
	externalPrefix netip.Prefix
}

func (m *Module) buildWANDesired(
	ctx context.Context,
	log *slog.Logger,
	wan WAN,
) (wanDesired, bool, error) {
	var empty wanDesired
	if wan.Translation == nil || wan.Translation.Mode == config.TranslationNative {
		return empty, false, nil
	}

	policy := wan.Translation.NPT
	if policy == nil {
		return empty, false, fmt.Errorf("%s: %w", wan.Key(), errMissingNPTv6Policy)
	}

	externalPrefix := policy.ExternalPrefix.Masked()
	if policy.ExternalSource != config.PrefixConfigured {
		pfx, found, err := m.src.Prefix(ctx, wan.Iface)
		if err != nil {
			log.WarnContext(
				ctx,
				"npt: pd lookup failed; skipping WAN",
				"wan",
				wan.Key(),
				"iface",
				wan.Iface,
				"err",
				err,
			)

			return empty, false, nil
		}

		if !found {
			log.WarnContext(
				ctx,
				"npt: no delegated prefix; skipping WAN",
				"wan",
				wan.Key(),
				"iface",
				wan.Iface,
			)

			return empty, false, nil
		}

		bits := policy.DelegatedPrefixBits()

		if bits < pfx.Bits() {
			return empty, false, fmt.Errorf(
				"%s delegated %s (required /%d): %w",
				wan.Key(),
				pfx,
				bits,
				errDelegatedTooLong,
			)
		}

		externalPrefix = netip.PrefixFrom(pfx.Addr(), bits).Masked()
	}

	mappings, err := resolveAddressMappings(policy.AddressMappings, externalPrefix)
	if err != nil {
		return empty, false, fmt.Errorf("npt: %s: %w", wan.Key(), err)
	}

	pair := nptpolicy.PrefixPair{
		ID:                    pairID(wan.Key()),
		Internal:              policy.InternalPrefix.Masked(),
		External:              externalPrefix,
		SourceExceptions:      nil,
		DestinationExceptions: nil,
	}
	mappingExceptions(&pair, mappings)
	if err := m.localWANExceptions(ctx, log, wan, &pair); err != nil {
		return empty, false, err
	}

	if err := nptpolicy.ValidatePair(pair); err != nil {
		return empty, false, fmt.Errorf("npt: %s: %w", wan.Key(), err)
	}

	return wanDesired{
		rules: buildWANRules(wanRuleInput{
			Iface:    wan.Iface,
			Mappings: mappings,
		}),
		mappings:       mappings,
		pair:           pair,
		externalPrefix: externalPrefix,
	}, true, nil
}

func pairID(name string) uint16 {
	hash := fnv.New32a()
	_, _ = hash.Write([]byte(name))
	id := uint16(hash.Sum32() & pairIDMask)
	if id == 0 {
		return 1
	}

	return id
}

func (m *Module) handleNATApplyFailure(
	ctx context.Context,
	log *slog.Logger,
	delegated map[string]netip.Prefix,
	desired desiredRules,
	pairs map[string]nptpolicy.PrefixPair,
	applyErr error,
) error {
	translation, policyErr := m.interfacePolicies(ctx, log, m.activePairs)
	_, nativeReady, _, policyErr := m.reconcileTranslator(
		ctx,
		log,
		m.activePairs,
		translation,
		policyErr,
	)
	readErr := m.publishLiveState(ctx, log, delegated, desired, false, nil, nativeReady, pairs)
	if recoveryErr := errors.Join(policyErr, readErr); recoveryErr != nil {
		log.WarnContext(ctx, "IPv6 translation recovery verification failed", "err", recoveryErr)
	}

	return errors.Join(applyErr, policyErr, readErr)
}

// onMonitorEvent reconciles NPTv6 when an IPv6
// address is added or removed on a watched link.
//
// Callstack: kernel > monitors > [npt] > reconcile
//
// Called by:
//
//	Env.StartModuleMonitors (monitors.go)
//
// Calls:
//   - isAddrEvent (npt.go)
//   - Module.Reconcile (npt.go)
//
// What it does:
//  1. Ignores events other than address add or
//     delete notifications.
//  2. Runs Module.Reconcile so prefix changes
//     update nftables and eBPF right away.
func (m *Module) onMonitorEvent(ctx context.Context, log *slog.Logger, event netif.Event) {
	if !isAddrEvent(event) {
		return
	}

	eventLog := log.With("kind", event.Kind.String(), "iface", event.Iface, "cidr", event.CIDR)
	eventLog.DebugContext(ctx, "npt: addr event, reconciling")
	if err := m.Reconcile(ctx, eventLog); err != nil {
		eventLog.WarnContext(ctx, "npt: reconcile after addr event failed", "err", err)
	}
}

// isAddrEvent selects address add/delete events: a PD renumber surfaces as an
// address change on the WAN iface, which is what should trigger a reconcile.
func isAddrEvent(event netif.Event) bool {
	return event.Kind == netif.EvAddrAdded || event.Kind == netif.EvAddrDeleted
}

func watchedIfaces(cfg Config) []string {
	seen := make(map[string]bool, len(cfg.WANs))

	ifaces := slices.Clone(cfg.InternalInterfaces)
	for _, iface := range ifaces {
		seen[iface] = true
	}

	for _, wan := range cfg.WANs {
		if wan.Iface == "" || seen[wan.Iface] {
			continue
		}

		seen[wan.Iface] = true
		ifaces = append(ifaces, wan.Iface)
	}

	return ifaces
}

func init() {
	controller.Register(
		moduleName,
		func(cfg controller.ModuleConfig) (controller.Module, error) {
			return New(cfg)
		},
	)
}

func (m *Module) startMonitors(ctx context.Context) {
	monitorCtx, cancel := context.WithCancel(ctx)
	m.stopMonitors = cancel
	m.Env.StartModuleMonitors(
		monitorCtx,
		m.Log,
		moduleName,
		watchedIfaces(m.cfg),
		m.Env.ConfiguredConnections(),
		m.onMonitorEvent,
	)
}
