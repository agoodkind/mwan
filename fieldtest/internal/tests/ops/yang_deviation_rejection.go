package ops

// YANG deviation not-supported rejection scenario
// (MWAN-873) verifies that mwan-daemon check-network
// rejects every unsupported IETF leaf marked
// deviation not-supported in
// goodkind-mwan-steering.yang while preserving the
// active LoadedNetworkHash.
//
// Example:
//
//	Running yang-deviation-not-supported-rejection
//	tests all seven deviated leaves (description,
//	ipv4/mtu, ipv6/mtu, ipv4/neighbor,
//	ipv6/neighbor, dup-addr-detect-transmits,
//	autoconf) against mwan-daemon check-network.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

const yangDeviationRejectionID = "yang-deviation-not-supported-rejection"

var (
	errYANGDeviationTemplateBuild = errors.New(
		"failed to build YANG deviation test variant from base network.json",
	)
	errYANGDeviationAccepted = errors.New(
		"mwan-daemon check-network accepted an unsupported IETF leaf marked deviation not-supported",
	)
	errYANGDeviationHashChanged = errors.New(
		"LoadedNetworkHash changed during offline check-network deviation tests",
	)
)

type yangDeviationVariant struct {
	name    string
	payload []byte
}

type yangDeviationSpec struct {
	name        string
	anchor      string
	replacement string
}

func yangDeviationSpecs() []yangDeviationSpec {
	const (
		ifaceAnchor = `"name": "enp3s0f0s12",`
		ipv4Anchor  = `"ietf-ip:ipv4": {`
		ipv6Anchor  = `"ietf-ip:ipv6": {`
	)

	return []yangDeviationSpec{
		{
			name:        "interface-description",
			anchor:      ifaceAnchor,
			replacement: ifaceAnchor + "\n        \"description\": \"unsupported\",",
		},
		{
			name:        "ipv4-mtu",
			anchor:      ipv4Anchor,
			replacement: ipv4Anchor + "\n          \"mtu\": 1500,",
		},
		{
			name:        "ipv6-mtu",
			anchor:      ipv6Anchor,
			replacement: ipv6Anchor + "\n          \"mtu\": 1500,",
		},
		{
			name:   "ipv4-neighbor",
			anchor: ipv4Anchor,
			replacement: ipv4Anchor + "\n" +
				`          "neighbor": [{"ip": "203.0.113.1", "link-layer-address": "00:00:5e:00:53:01"}],`,
		},
		{
			name:   "ipv6-neighbor",
			anchor: ipv6Anchor,
			replacement: ipv6Anchor + "\n" +
				`          "neighbor": [{"ip": "2001:db8:30::ffff", "link-layer-address": "00:00:5e:00:53:01"}],`,
		},
		{
			name:        "ipv6-dup-addr-detect-transmits",
			anchor:      ipv6Anchor,
			replacement: ipv6Anchor + "\n          \"dup-addr-detect-transmits\": 1,",
		},
		{
			name:        "ipv6-autoconf",
			anchor:      ipv6Anchor,
			replacement: ipv6Anchor + "\n          \"autoconf\": {\"create-global-addresses\": true},",
		},
	}
}

// YANGDeviationNotSupportedRejection returns the
// yang-deviation-not-supported-rejection scenario
// definition (MWAN-873).
//
// Callstack: cli > tests > [yang-deviation-not-supported-rejection]
//
// Called by:
//
//	All (internal/tests/registry.go)
//
// Calls:
//   - newControlPlaneTest (common.go)
//   - verifyYANGDeviationRejectionAction (yang_deviation_rejection.go)
//
// What it does:
//  1. Builds seven JSON documents from the valid
//     base network.json, each adding one IETF leaf
//     marked deviate not-supported in
//     goodkind-mwan-steering.yang.
//  2. Runs mwan-daemon check-network on every
//     variant and fails if any variant succeeds.
//  3. Verifies LoadedNetworkHash remains unchanged.
//
// Example:
//
//	The returned Test has ID
//	"yang-deviation-not-supported-rejection" and
//	runs at MTU 1500.
func YANGDeviationNotSupportedRejection() runner.Test {
	return newControlPlaneTest(controlPlaneTestSpec{
		id: yangDeviationRejectionID,
		summary: "Verify YANG schema rejects every unsupported IETF leaf marked " +
			"deviation not-supported in goodkind-mwan-steering.yang",
		networkJSON:   nil,
		configTOML:    nil,
		birdConf:      nil,
		ports:         nil,
		action:        verifyYANGDeviationRejectionAction,
		actionCleanup: nil,
	})
}

func buildYANGDeviationVariants(base []byte) ([]yangDeviationVariant, error) {
	baseText := string(base)
	specs := yangDeviationSpecs()

	variants := make([]yangDeviationVariant, 0, len(specs))
	for _, spec := range specs {
		before, after, found := strings.CutLast(baseText, spec.anchor)
		if !found {
			slog.Error(
				"build YANG deviation variant failed",
				"variant",
				spec.name,
				"err",
				errYANGDeviationTemplateBuild,
			)

			return nil, fmt.Errorf("%w (%s)", errYANGDeviationTemplateBuild, spec.name)
		}

		mutated := before + spec.replacement + after
		if !json.Valid([]byte(mutated)) {
			slog.Error(
				"built YANG deviation variant is invalid JSON",
				"variant",
				spec.name,
				"err",
				errYANGDeviationTemplateBuild,
			)

			return nil, fmt.Errorf(
				"%w (%s: invalid JSON)",
				errYANGDeviationTemplateBuild,
				spec.name,
			)
		}

		variants = append(
			variants,
			yangDeviationVariant{
				name:    spec.name,
				payload: []byte(mutated),
			},
		)
	}

	return variants, nil
}

func verifyYANGDeviationRejectionAction(
	ctx context.Context,
	_ runner.Host,
	gatewayClient runner.Gateway,
) error {
	variants, err := buildYANGDeviationVariants(baseNetworkJSON)
	if err != nil {
		return err
	}

	beforeHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		return fmt.Errorf("read baseline LoadedNetworkHash: %w", err)
	}

	for _, variant := range variants {
		out, checkErr := gatewayClient.CheckNetwork(ctx, variant.payload)
		if checkErr == nil {
			slog.Error(
				"check-network accepted deviated IETF leaf",
				"variant",
				variant.name,
				"output",
				out,
				"err",
				errYANGDeviationAccepted,
			)

			return fmt.Errorf("%w: %s", errYANGDeviationAccepted, variant.name)
		}
	}

	slog.Info("verified YANG deviation rejection", "variants_rejected", len(variants))

	afterHash, err := gatewayClient.LoadedNetworkHash(ctx)
	if err != nil {
		return fmt.Errorf("read post-check LoadedNetworkHash: %w", err)
	}

	if afterHash != beforeHash {
		return fmt.Errorf(
			"%w: before=%s after=%s",
			errYANGDeviationHashChanged,
			beforeHash,
			afterHash,
		)
	}

	return nil
}
