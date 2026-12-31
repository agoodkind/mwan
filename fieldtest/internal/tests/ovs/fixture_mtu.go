package ovs

// A host can send 1500-byte packets through a
// card that still accepts 1600 bytes. Check both
// ends before disabling a port or testing a tunnel.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strconv"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type portMTUObserver interface {
	WaitPortMTUs(ctx context.Context, mtu int, ports ...string) error
}

type linkMTUReader interface {
	LinkMTU(namespace, link string) (int, error)
}

type hardwareAction func(context.Context, runner.Host, runner.Gateway) error

var errPortMTU = errors.New("cannot verify the physical port MTUs")

func withPortMTU(config runner.GatewayConfig, action hardwareAction) hardwareAction {
	return func(ctx context.Context, host runner.Host, gateway runner.Gateway) error {
		reader, ok := host.(linkMTUReader)
		if !ok {
			return errPortMTU
		}

		mtu, err := reader.LinkMTU(probeNamespace, linkProbeNIC)
		if err != nil {
			slog.Error("read probe MTU failed", "err", err)

			return fmt.Errorf("read probe MTU: %w", err)
		}

		if err := preparePortMTU(ctx, gateway, config, mtu); err != nil {
			return err
		}

		return action(ctx, host, gateway)
	}
}

// Only fixtures with uniform link settings opt in.
// Wait for both physical ports before measuring.
func preparePortMTU(
	ctx context.Context,
	gateway runner.Gateway,
	config runner.GatewayConfig,
	mtu int,
) error {
	observer, ok := gateway.(portMTUObserver)
	if !ok {
		return errPortMTU
	}

	const field = `"mtu": `

	marker := []byte(field + strconv.Itoa(mtuJumbo))
	if !bytes.Contains(config.NetworkJSON, marker) {
		return errPortMTU
	}

	replacement := []byte(field + strconv.Itoa(mtu))
	config.NetworkJSON = bytes.ReplaceAll(config.NetworkJSON, marker, replacement)
	config.ConfigTOML = nil

	if err := gateway.ReloadDaemon(ctx, &config); err != nil {
		slog.Error("reload port MTU failed", "mtu", mtu, "err", err)

		return fmt.Errorf("reload port MTU %d: %w", mtu, err)
	}

	if err := observer.WaitPortMTUs(ctx, mtu, phyPortLAN, phyPortWAN); err != nil {
		slog.Error("verify physical MTUs failed", "mtu", mtu, "err", err)

		return fmt.Errorf("verify physical MTUs: %w", err)
	}

	if err := gateway.WaitHealthy(ctx); err != nil {
		slog.Error("gateway health check failed", "err", err)

		return fmt.Errorf("check gateway after MTU change: %w", err)
	}

	slog.Info("Verified OVS port MTUs", "p1", mtu, "p0", mtu)

	return nil
}
