package wanroutes

import (
	"context"
	"errors"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/core/netstate"
)

const (
	rtTableMain    = 254
	rtnUnreachable = 3
)

var errBackendRequired = errors.New("wan.routes: routing backend is required")

// RoutingBackend executes kernel policy-rule and
// routing-table operations for wanroutes.
type RoutingBackend interface {
	StartRuleMonitor(
		ctx context.Context,
		log *slog.Logger,
		onEvent func(netstate.RuleEvent),
	) error
	ReconcileRules(
		ctx context.Context,
		log *slog.Logger,
		rules []netstate.DesiredRule,
	) error
	ReconcileRulesAtPriority(
		ctx context.Context,
		log *slog.Logger,
		family string,
		priority int,
		rules []netstate.DesiredRule,
	) error
	RemoveRuleAtPriority(
		ctx context.Context,
		log *slog.Logger,
		family string,
		priority int,
	) error
	ReconcileTableDefault(
		ctx context.Context,
		log *slog.Logger,
		want netstate.RouteSpec,
	) error
	SetTableRoute(
		ctx context.Context,
		log *slog.Logger,
		want netstate.RouteSpec,
		present bool,
	) error
	ListRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		tableID int,
		protocol int,
	) ([]netstate.CurrentRoute, error)
	ListConnectedRoutes(
		ctx context.Context,
		log *slog.Logger,
		family string,
		ifaces []string,
	) (map[netip.Prefix]netstate.CurrentRoute, error)
	IfaceDefaultGateway(
		family string,
		iface string,
	) (gateway string, linkNotFound bool, err error)
	SetUnreachableRoutes(
		ctx context.Context,
		log *slog.Logger,
		tableID int,
		metric int,
		protocol int,
		halves []string,
		wanted bool,
	) error
}
