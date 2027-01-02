// Package systemd provides D-Bus adapters for
// systemd-resolved per-link DNS configuration.
package systemd

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"

	"github.com/godbus/dbus/v5"
	"goodkind.io/mwan/core/dnsresolver"
)

var errInvalidResolverLinkIndex = errors.New("invalid resolver link index")

const (
	resolveService   = "org.freedesktop.resolve1"
	managerInterface = resolveService + ".Manager"
	linkInterface    = resolveService + ".Link"
	resolveObject    = "/org/freedesktop/resolve1"
)

// NewResolvedOpener returns a systemd-resolved
// opener for core/dnsresolver.Ownership.
//
// Callstack: start > runtime > [systemd] > dbus
//
// Called by:
//
//	daemon runtime and systemd integration tests.
//
// What it does:
//  1. Returns a ResolvedOpener that dials the
//     system D-Bus socket on demand.
//
// Example:
//
//	Runtime wiring passes NewResolvedOpener into
//	dnsresolver.NewOwnership.
func NewResolvedOpener() dnsresolver.ResolvedOpener {
	return func() (dnsresolver.ResolvedClient, error) {
		connection, err := dbus.SystemBusPrivate()
		if err != nil {
			return nil, failure("connect system bus", err)
		}

		if err := connection.Auth(nil); err != nil {
			_ = connection.Close()

			return nil, failure("authenticate system bus", err)
		}

		if err := connection.Hello(); err != nil {
			_ = connection.Close()

			return nil, failure("register system bus connection", err)
		}

		return &resolvedClient{
			connection: connection,
			manager:    connection.Object(resolveService, dbus.ObjectPath(resolveObject)),
		}, nil
	}
}

type resolvedClient struct {
	connection *dbus.Conn
	manager    dbus.BusObject
}

func (c *resolvedClient) Close() error {
	if err := c.connection.Close(); err != nil {
		return failure("close system bus connection", err)
	}

	return nil
}

func (c *resolvedClient) DNS(
	ctx context.Context,
	index int,
) ([]dnsresolver.DNS, error) {
	values := []dnsresolver.DNS{}
	value, err := c.property(ctx, index, "DNSEx")
	if err != nil {
		return nil, err
	}

	if err := value.Store(&values); err != nil {
		return nil, failure("decode resolved DNS", err)
	}

	return values, nil
}

func (c *resolvedClient) Domains(
	ctx context.Context,
	index int,
) ([]dnsresolver.Domain, error) {
	values := []dnsresolver.Domain{}
	value, err := c.property(ctx, index, "Domains")
	if err != nil {
		return nil, err
	}

	if err := value.Store(&values); err != nil {
		return nil, failure("decode resolved domains", err)
	}

	return values, nil
}

func (c *resolvedClient) SetDNS(
	ctx context.Context,
	index int,
	values []dnsresolver.DNS,
) error {
	if index <= 0 || index > math.MaxInt32 {
		slog.WarnContext(
			ctx,
			"resolver link index out of range",
			"index",
			index,
			"err",
			errInvalidResolverLinkIndex,
		)

		return fmt.Errorf("%w: %d", errInvalidResolverLinkIndex, index)
	}

	if values == nil {
		values = []dnsresolver.DNS{}
	}

	if err := c.manager.CallWithContext(
		ctx,
		managerInterface+".SetLinkDNSEx",
		0,
		int32(index),
		values,
	).Err; err != nil {
		return failure("set resolved DNS", err)
	}

	return nil
}

func (c *resolvedClient) SetDomains(
	ctx context.Context,
	index int,
	values []dnsresolver.Domain,
) error {
	if index <= 0 || index > math.MaxInt32 {
		slog.WarnContext(
			ctx,
			"resolver link index out of range",
			"index",
			index,
			"err",
			errInvalidResolverLinkIndex,
		)

		return fmt.Errorf("%w: %d", errInvalidResolverLinkIndex, index)
	}

	if values == nil {
		values = []dnsresolver.Domain{}
	}

	if err := c.manager.CallWithContext(
		ctx,
		managerInterface+".SetLinkDomains",
		0,
		int32(index),
		values,
	).Err; err != nil {
		return failure("set resolved domains", err)
	}

	return nil
}

func (c *resolvedClient) property(
	ctx context.Context,
	index int,
	name string,
) (dbus.Variant, error) {
	if index <= 0 || index > math.MaxInt32 {
		slog.WarnContext(
			ctx,
			"resolver link index out of range",
			"index",
			index,
			"err",
			errInvalidResolverLinkIndex,
		)

		return dbus.Variant{}, fmt.Errorf("%w: %d", errInvalidResolverLinkIndex, index)
	}

	var objectPath dbus.ObjectPath
	if err := c.manager.CallWithContext(ctx, managerInterface+".GetLink", 0, int32(index)).Store(
		&objectPath,
	); err != nil {
		return dbus.Variant{}, failure("get resolved link", err)
	}

	var value dbus.Variant
	if err := c.connection.Object(resolveService, objectPath).
		CallWithContext(
			ctx,
			"org.freedesktop.DBus.Properties.Get",
			0,
			linkInterface,
			name,
		).Store(
		&value,
	); err != nil {
		return dbus.Variant{}, failure("read resolved "+name, err)
	}

	return value, nil
}

func failure(operation string, err error) error {
	slog.Warn("resolver operation failed", "operation", operation, "result", "failed")

	return fmt.Errorf("%s: %w", operation, err)
}
