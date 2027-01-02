package probe

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/cloudflare/cloudflare-go/v7"
	"github.com/cloudflare/cloudflare-go/v7/load_balancers"
	"github.com/cloudflare/cloudflare-go/v7/option"

	"goodkind.io/mwan/core/observation"
)

func readCloudflarePoolHealth(
	ctx context.Context,
	accountID string,
	tokenFile string,
	poolID string,
) (observation.PoolHealth, observation.Availability, string) {
	var empty observation.PoolHealth
	if accountID == "" || tokenFile == "" {
		return empty, observation.AvailabilityMissing,
			"cloudflare account or protected token file is unavailable"
	}

	if !filepath.IsAbs(tokenFile) {
		return empty, observation.AvailabilityError,
			"cloudflare credential file path must be absolute"
	}

	file, err := os.Open(tokenFile)
	if err != nil {
		return empty, observation.AvailabilityError,
			"cloudflare credential file cannot be opened"
	}

	defer func() { _ = file.Close() }()
	info, err := file.Stat()
	if err != nil || !info.Mode().IsRegular() || info.Mode().Perm()&0o077 != 0 ||
		info.Size() > 4096 {
		return empty, observation.AvailabilityError,
			"cloudflare credential file requires private regular-file permissions"
	}

	tokenBytes := make([]byte, info.Size())
	if _, err := io.ReadFull(file, tokenBytes); err != nil {
		return empty, observation.AvailabilityError,
			"cloudflare credential file cannot be read"
	}

	token := strings.TrimSpace(string(tokenBytes))
	if token == "" {
		return empty, observation.AvailabilityError,
			"cloudflare credential file is empty"
	}

	service := load_balancers.NewPoolHealthService(
		option.WithEnvironmentProduction(),
		option.WithAPIToken(token),
	)
	reply, err := service.Get(
		ctx,
		poolID,
		load_balancers.PoolHealthGetParams{
			AccountID: cloudflare.F(accountID),
		},
	)
	if err != nil {
		return empty, observation.AvailabilityError,
			"cloudflare pool health read failed"
	}

	if reply == nil || reply.PoolID != poolID {
		return empty, observation.AvailabilityError,
			"cloudflare response pool identity does not match"
	}

	health, valid := decodePoolHealth(reply)
	if !valid {
		return health, observation.AvailabilityMissing,
			"cloudflare response omits required region or origin health"
	}

	return health, observation.AvailabilityComplete, ""
}

func decodePoolHealth(reply *load_balancers.PoolHealthGetResponse) (observation.PoolHealth, bool) {
	health := observation.PoolHealth{ID: reply.PoolID, Regions: nil}
	// The API uses dynamic region and hostname keys; the SDK retains them as raw fields.
	for name, field := range reply.POPHealth.JSON.ExtraFields {
		var region load_balancers.PoolHealthGetResponsePOPHealth
		if err := json.Unmarshal(
			[]byte(field.Raw()),
			&region,
		); err != nil || region.JSON.Healthy.IsNull() ||
			region.JSON.Healthy.IsInvalid() {
			return health, false
		}

		observed := observation.PoolRegion{Name: name, Healthy: region.Healthy, Origins: nil}
		for _, origin := range region.Origins {
			for hostname, value := range origin.JSON.ExtraFields {
				var status load_balancers.PoolHealthGetResponsePOPHealthOriginsIP
				if err := json.Unmarshal(
					[]byte(value.Raw()),
					&status,
				); err != nil || status.JSON.Healthy.IsNull() ||
					status.JSON.Healthy.IsInvalid() {
					return health, false
				}

				observed.Origins = append(
					observed.Origins,
					observation.PoolOrigin{Name: hostname, Health: status},
				)
			}
		}

		if len(observed.Origins) == 0 {
			return health, false
		}

		slices.SortFunc(
			observed.Origins,
			func(left, right observation.PoolOrigin) int {
				return strings.Compare(left.Name, right.Name)
			},
		)
		health.Regions = append(health.Regions, observed)
	}

	slices.SortFunc(
		health.Regions,
		func(left, right observation.PoolRegion) int {
			return strings.Compare(left.Name, right.Name)
		},
	)

	return health, len(health.Regions) > 0
}
