package netif

import (
	"bufio"
	"errors"
	"fmt"
	"log/slog"
	"os"
	"strings"
)

const (
	// DefaultHealthStatePath is the shell health daemon's runtime state file.
	DefaultHealthStatePath = "/var/run/mwan-health.state"
	// HealthStateHealthy is the state written for a WAN that passed probes.
	HealthStateHealthy = "healthy"
	// HealthStateUnhealthy is the state written for a WAN that failed probes.
	HealthStateUnhealthy = "unhealthy"
	// HealthStateUnknown is the fallback when no state is recorded for a WAN.
	HealthStateUnknown = "unknown"
)

// HealthStates maps WAN names to the state strings from the health state file.
type HealthStates map[string]string

// ReadHealthState parses per-WAN health verdicts from the state file at path
// when wanroutes or CLI helpers check health daemon output.
//
// A missing file returns an empty HealthStates map with a nil error.
// Non-missing open errors and scanner errors are logged through [slog.Error]
// and returned wrapped.
//
// Example:
//
//	Input:  /run/mwan/health.state containing "wan-isp1: healthy"
//	Output: HealthStates map with wan-isp1 mapped to "healthy".
func ReadHealthState(path string) (HealthStates, error) {
	file, err := os.Open(path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return HealthStates{}, nil
		}

		slog.Error("netif: ReadHealthState open failed", "path", path, "err", err)

		return nil, fmt.Errorf("open health state %q: %w", path, err)
	}

	defer func() {
		_ = file.Close()
	}()

	states := HealthStates{}

	scanner := bufio.NewScanner(file)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}

		wanName, state, ok := strings.Cut(line, ":")
		if !ok {
			continue
		}

		states[strings.TrimSpace(wanName)] = strings.TrimSpace(state)
	}

	if err := scanner.Err(); err != nil {
		slog.Error("netif: ReadHealthState scan failed", "path", path, "err", err)

		return nil, fmt.Errorf("scan health state %q: %w", path, err)
	}

	return states, nil
}

// State looks up the recorded health verdict for wanName in a parsed
// HealthStates map.
//
// When wanName is absent from the map, State returns HealthStateUnknown
// without mutating the receiver.
//
// Example:
//
//	Input:  lookup "wan-backup" absent from /run/mwan/health.state
//	Output: "unknown" returned without mutating HealthStates.
func (s HealthStates) State(wanName string) string {
	state, ok := s[wanName]
	if !ok {
		return HealthStateUnknown
	}

	return state
}

// HealthIsHealthy reports whether a health state string allows routing
// traffic over a WAN interface.
//
// Both HealthStateHealthy and HealthStateUnknown return true so unprobed
// interfaces are not prematurely drained; only HealthStateUnhealthy returns
// false.
//
// Example:
//
//	Input:  health verdict "unhealthy" for enwan0
//	Output: false so wanroutes drains flows away from enwan0.
func HealthIsHealthy(state string) bool {
	return state != HealthStateUnhealthy
}
