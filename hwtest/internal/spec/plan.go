package spec

import (
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

const (
	// MinFullDeliverySeconds is the minimum duration for a full-delivery
	// throughput claim under the project rules.
	MinFullDeliverySeconds = 600
	// MinMTU is the smallest supported Ethernet payload MTU for card tests.
	MinMTU = 1500
	// MaxMTU is the largest supported test MTU configured without jumbo setup.
	MaxMTU = 9000
)

var (
	errPlanEmptyLabel   = errors.New("run_label is required")
	errPlanMissingMTUs  = errors.New("mtus must contain at least one value")
	errPlanInvalidMTU   = errors.New("mtu is out of valid range")
	errPlanNoScenarios  = errors.New("scenarios must contain at least one entry")
	errPlanInvalidDur   = errors.New("duration_seconds must be positive")
	errPlanShortFullDel = errors.New("full-delivery scenario requires at least 600 seconds")
	errPlanCardReboot   = errors.New("card_reboot scenario requires allow_card_reboot=true")
	errPlanBadRate      = errors.New("rate_bps cannot be negative")
)

// ScenarioSpec selects one scenario and configures its duration and rate.
type ScenarioSpec struct {
	Name            string `json:"name"`
	DurationSeconds int    `json:"duration_seconds"`
	RateBPS         int64  `json:"rate_bps,omitempty"`
	FullDelivery    bool   `json:"full_delivery,omitempty"`
	AddressFamily   string `json:"address_family,omitempty"`
	Required        bool   `json:"required"`
}

// Plan selects scenarios and parameters for one hardware test run.
// PowerEdge restarts are intentionally absent from this schema.
type Plan struct {
	RunLabel        string         `json:"run_label"`
	MTUs            []int          `json:"mtus"`
	AllowCardReboot bool           `json:"allow_card_reboot,omitempty"`
	Scenarios       []ScenarioSpec `json:"scenarios"`
}

// LoadPlan reads, strictly decodes, validates, and hashes a test plan JSON
// file.
//
// It enforces MTU bounds, positive durations, the 600-second rule for
// full-delivery claims, and explicit opt-in before allowing card reboots.
//
// Example:
//
//	{"run_label":"m31","mtus":[1500,1600],"scenarios":[{"name":"plain",
//	"duration_seconds":600,"full_delivery":true,"required":true}]}
//	returns a validated Plan and its lowercase SHA-256 hex digest.
func LoadPlan(path string) (Plan, string, error) {
	var plan Plan
	hash, err := loadAndHash(
		path,
		"plan",
		func(decoder *json.Decoder) error { return decoder.Decode(&plan) },
		plan.Validate,
	)
	if err != nil {
		slog.Error("load plan failed", "path", path, "err", err)

		return Plan{}, "", err
	}

	return plan, hash, nil
}

// Validate checks plan parameters before any remote host connection opens.
//
// It verifies the run label is non-empty, each MTU sits inside 1500..9000,
// and each scenario meets duration, rate, and reboot authorization rules.
//
// Example:
//
//	A full_delivery scenario with duration_seconds set to 15 returns
//	"full-delivery scenario requires at least 600 seconds".
func (p *Plan) Validate() error {
	if strings.TrimSpace(p.RunLabel) == "" {
		return errPlanEmptyLabel
	}

	if len(p.MTUs) == 0 {
		return errPlanMissingMTUs
	}

	for _, mtu := range p.MTUs {
		if mtu < MinMTU || mtu > MaxMTU {
			slog.Warn("MTU outside supported range", "mtu", mtu)

			return fmt.Errorf("%w: %d", errPlanInvalidMTU, mtu)
		}
	}

	if len(p.Scenarios) == 0 {
		return errPlanNoScenarios
	}

	for _, scenario := range p.Scenarios {
		if err := validateScenario(scenario, p.AllowCardReboot); err != nil {
			slog.Warn("invalid scenario in plan", "scenario", scenario.Name, "err", err)

			return fmt.Errorf("scenario %s: %w", scenario.Name, err)
		}
	}

	return nil
}

func validateScenario(scenario ScenarioSpec, allowCardReboot bool) error {
	if scenario.DurationSeconds <= 0 {
		return errPlanInvalidDur
	}

	if scenario.RateBPS < 0 {
		return errPlanBadRate
	}

	if scenario.FullDelivery && scenario.DurationSeconds < MinFullDeliverySeconds {
		return errPlanShortFullDel
	}

	if scenario.Name == "card_reboot" && !allowCardReboot {
		return errPlanCardReboot
	}

	return nil
}
