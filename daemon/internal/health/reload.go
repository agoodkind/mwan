package health

// Runtime SIGHUP reloads update WAN probe policies in place. Unchanged WANs
// retain their hysteresis verdicts, changed or added WANs reset to
// StateUnknown, and removed WANs resolve active outage alerts.
//
// Example:
//
//	isp-a targets unchanged -> keep StateHealthy and hysteresis counters
//	isp-b target changed    -> reset to StateUnknown and schedule probe

import (
	"context"
	"fmt"
	"log/slog"
	"maps"
	"reflect"
	"slices"
	"time"

	"goodkind.io/mwan/daemon/internal/controller"
)

// ValidateReload checks whether settings can replace the active health probe
// policy during a SIGHUP reload without mutating active state.
//
// It checks the settings type, state_file immutability, observations
// immutability, and probe policy validation against the current configuration.
//
// Example:
//
//	Input:  Config with a changed StateFile path
//	Output: error wrapping controller.ErrReloadSettings
func (m *Module) ValidateReload(ctx context.Context, settings controller.ModuleConfig) error {
	log := m.Log
	if log == nil {
		log = slog.Default()
	}

	next, ok := settings.(Config)
	if !ok {
		log.WarnContext(ctx, "health: invalid reload settings", "err", controller.ErrReloadSettings)

		return fmt.Errorf("%w: health received %T", controller.ErrReloadSettings, settings)
	}

	applyDefaults(&next)

	current := m.configSnapshot()

	return validateReloadSettings(ctx, log, current, next)
}

// Reconfigure replaces the health probe policy during a runtime SIGHUP reload.
//
// Unchanged WANs preserve their current verdict and hysteresis counters. Added
// or changed WANs reset to StateUnknown for probing, and removed WANs resolve
// active unhealthy alerts.
//
// Example:
//
//	isp-a targets unchanged -> keep StateHealthy
//	isp-b target changed    -> reset to StateUnknown
func (m *Module) Reconfigure(ctx context.Context, settings controller.ModuleConfig) error {
	log := m.Log
	if log == nil {
		log = slog.Default()
	}

	next, ok := settings.(Config)
	if !ok {
		log.WarnContext(ctx, "health: invalid reload settings", "err", controller.ErrReloadSettings)

		return fmt.Errorf("%w: health received %T", controller.ErrReloadSettings, settings)
	}

	applyDefaults(&next)

	m.cycleMu.Lock()
	defer m.cycleMu.Unlock()

	current := m.configSnapshot()
	if err := validateReloadSettings(ctx, log, current, next); err != nil {
		return err
	}

	reconfigured := m.reconfigureWANStates(current, next)

	if len(next.WANs) > 0 || len(current.WANs) > 0 {
		if err := m.writeStateFile(ctx, log, next, reconfigured.statuses); err != nil {
			return fmt.Errorf("health: update state file on reload: %w", err)
		}
	}

	m.Lock()
	m.cfg = next
	m.statuses = reconfigured.statuses
	m.familyStates = maps.Clone(reconfigured.families)
	m.lastProbeAt = reconfigured.lastProbeAt
	m.lastFamilyProbeAt = reconfigured.lastFamilyProbeAt
	m.Unlock()

	m.families = reconfigured.families
	m.lastTransition = reconfigured.transitions
	m.lastResults = reconfigured.lastResults

	m.resolveRemovedWANAlerts(ctx, current.WANs, reconfigured.active)

	if len(next.WANs) > 0 || len(current.WANs) > 0 {
		m.publishLiveState(next, reconfigured.statuses, reconfigured.lastResults)
	}

	if reconfigured.needsProbe && len(next.WANs) > 0 {
		m.reconcileMu.Lock()
		m.reconcilePending = true
		m.reconcileMu.Unlock()
	}

	if m.loopReset != nil {
		select {
		case m.loopReset <- struct{}{}:
		default:
		}
	}

	return nil
}

func validateReloadSettings(
	ctx context.Context,
	log *slog.Logger,
	current Config,
	next Config,
) error {
	if next.StateFile != current.StateFile {
		log.WarnContext(ctx, "health: state_file change requires restart")

		return fmt.Errorf("%w: health state_file requires a restart", controller.ErrReloadSettings)
	}

	if !reflect.DeepEqual(next.Observations, current.Observations) {
		log.WarnContext(ctx, "health: observations change requires restart")

		return fmt.Errorf("%w: health observations require a restart", controller.ErrReloadSettings)
	}

	if err := validateConfig(next); err != nil {
		log.WarnContext(ctx, "health: invalid reload config", "err", err)

		return fmt.Errorf("health: invalid reload config: %w", err)
	}

	return nil
}

type reconfiguredWANState struct {
	active            map[string]bool
	statuses          map[string]wanStatus
	families          map[string]familyStatuses
	transitions       map[string]time.Time
	lastResults       map[string]probeResult
	lastProbeAt       map[string]time.Time
	lastFamilyProbeAt map[string]familyProbeTimes
	needsProbe        bool
}

func (m *Module) snapshotLastProbeAt() map[string]time.Time {
	m.Lock()
	defer m.Unlock()

	lastProbes := make(map[string]time.Time, len(m.lastProbeAt))
	maps.Copy(lastProbes, m.lastProbeAt)

	return lastProbes
}

func (m *Module) snapshotLastFamilyProbeAt() map[string]familyProbeTimes {
	m.Lock()
	defer m.Unlock()

	lastFamilyProbes := make(map[string]familyProbeTimes, len(m.lastFamilyProbeAt))
	maps.Copy(lastFamilyProbes, m.lastFamilyProbeAt)

	return lastFamilyProbes
}

func (m *Module) reconfigureWANStates(current Config, next Config) reconfiguredWANState {
	prevWANs := make(map[string]WAN, len(current.WANs))
	for _, wan := range current.WANs {
		prevWANs[wan.Key()] = wan
	}

	prevStatuses := m.snapshotStatuses()
	prevLastProbes := m.snapshotLastProbeAt()
	prevLastFamilyProbes := m.snapshotLastFamilyProbeAt()
	result := reconfiguredWANState{
		active:            make(map[string]bool, len(next.WANs)),
		statuses:          make(map[string]wanStatus, len(next.WANs)),
		families:          make(map[string]familyStatuses, len(next.WANs)),
		transitions:       make(map[string]time.Time, len(next.WANs)),
		lastResults:       make(map[string]probeResult, len(next.WANs)),
		lastProbeAt:       make(map[string]time.Time, len(next.WANs)),
		lastFamilyProbeAt: make(map[string]familyProbeTimes, len(next.WANs)),
		needsProbe:        false,
	}

	for _, wan := range next.WANs {
		key := wan.Key()
		result.active[key] = true
		prevWAN, existed := prevWANs[key]
		if existed && sameEffectiveWANPolicy(prevWAN, current, wan, next) {
			m.preserveUnchangedWANState(
				&result,
				key,
				prevStatuses,
				prevLastProbes,
				prevLastFamilyProbes,
			)

			continue
		}

		result.statuses[key] = wanStatus{State: StateUnknown, OKCount: 0, FailCount: 0}
		result.needsProbe = true
	}

	return result
}

func (m *Module) preserveUnchangedWANState(
	result *reconfiguredWANState,
	key string,
	prevStatuses map[string]wanStatus,
	prevLastProbes map[string]time.Time,
	prevLastFamilyProbes map[string]familyProbeTimes,
) {
	if status, ok := prevStatuses[key]; ok {
		result.statuses[key] = status
	} else {
		result.statuses[key] = wanStatus{State: StateUnknown, OKCount: 0, FailCount: 0}
		result.needsProbe = true
	}

	if family, ok := m.families[key]; ok {
		result.families[key] = family
	}

	if ts, ok := m.lastTransition[key]; ok {
		result.transitions[key] = ts
	}

	if probe, ok := m.lastResults[key]; ok {
		result.lastResults[key] = probe
	}

	if probedAt, ok := prevLastProbes[key]; ok {
		result.lastProbeAt[key] = probedAt
	}

	if familyProbedAt, ok := prevLastFamilyProbes[key]; ok {
		result.lastFamilyProbeAt[key] = familyProbedAt
	}
}

func (m *Module) resolveRemovedWANAlerts(
	ctx context.Context,
	previous []WAN,
	active map[string]bool,
) {
	alerts := m.deps.Alerts
	if alerts == nil && m.Env != nil {
		alerts = m.Env.Alerts
	}

	if alerts == nil {
		return
	}

	for _, prevWAN := range previous {
		key := prevWAN.Key()
		if active[key] {
			continue
		}

		if alerts.Active(alertKindWANUnhealthy, key) {
			alerts.Resolve(
				ctx,
				alertKindWANUnhealthy,
				key,
				"health: WAN removed from configuration",
				slog.String("iface", prevWAN.Iface),
			)
		}
	}
}

func sameEffectiveWANPolicy(prev WAN, prevCfg Config, next WAN, nextCfg Config) bool {
	return prev.WANRef == next.WANRef &&
		prev.Tier == next.Tier &&
		prev.checkInterval(prevCfg) == next.checkInterval(nextCfg) &&
		prevCfg.Timeout == nextCfg.Timeout &&
		prev.pingCount(prevCfg) == next.pingCount(nextCfg) &&
		prev.successThreshold(prevCfg) == next.successThreshold(nextCfg) &&
		prev.failureThreshold(prevCfg) == next.failureThreshold(nextCfg) &&
		prev.recoveryThreshold(prevCfg) == next.recoveryThreshold(nextCfg) &&
		slices.Equal(prev.targetsV4(prevCfg), next.targetsV4(nextCfg)) &&
		slices.Equal(prev.targetsV6(prevCfg), next.targetsV6(nextCfg)) &&
		slices.Equal(prev.httpURLs(prevCfg), next.httpURLs(nextCfg)) &&
		slices.Equal(prev.RequiredInterfaces, next.RequiredInterfaces)
}
