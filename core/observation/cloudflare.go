package observation

import (
	"context"

	"goodkind.io/mwan/core/observation/contract"
)

// PoolOrigin preserves the maintained SDK origin health
// fields.
type PoolOrigin = contract.PoolOrigin

// PoolRegion preserves the maintained SDK regional
// health fields.
type PoolRegion = contract.PoolRegion

// PoolHealth preserves the maintained SDK pool health
// fields.
type PoolHealth = contract.PoolHealth

func (executor *Executor) cloudflarePool(
	ctx context.Context,
	spec CheckSpec,
	result Result,
) Result {
	health, availability, reason := executor.config.Backend.CloudflarePoolHealth(
		ctx,
		executor.config.CloudflareAccountID,
		executor.config.CloudflareTokenFile,
		spec.CloudflarePoolID,
	)
	if len(health.Regions) > 0 || health.ID != "" {
		result.CloudflarePool = &health
	}

	if availability != AvailabilityComplete {
		result.Availability = availability
		result.Reason = reason

		return result
	}

	if !poolOriginsPresent(spec, health) {
		result.Availability = AvailabilityMissing
		result.Reason = "cloudflare response omits an expected origin"

		return result
	}

	result.Availability, result.Outcome = AvailabilityComplete, OutcomeFail
	if !poolHealthy(spec, health) {
		result.Reason = "cloudflare region or expected origin is unhealthy"

		return result
	}

	result.Outcome = OutcomePass
	result.Reason = "cloudflare reports healthy regions and expected origins"

	return result
}

func poolHealthy(spec CheckSpec, health PoolHealth) bool {
	if health.ID != spec.CloudflarePoolID || len(health.Regions) == 0 {
		return false
	}

	for _, region := range health.Regions {
		if !region.Healthy {
			return false
		}

		for _, expected := range spec.CloudflareExpectedOrigins {
			matched := false

			for _, origin := range region.Origins {
				if origin.Name == expected && origin.Health.Healthy {
					matched = true
				}
			}

			if !matched {
				return false
			}
		}
	}

	return true
}

func poolOriginsPresent(spec CheckSpec, health PoolHealth) bool {
	for _, region := range health.Regions {
		for _, expected := range spec.CloudflareExpectedOrigins {
			found := false

			for _, origin := range region.Origins {
				found = found || origin.Name == expected
			}

			if !found {
				return false
			}
		}
	}

	return true
}
