package cli

import (
	"context"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

// QueryClient defines read-only status, metrics,
// and configuration RPCs on mwan-daemon.
type QueryClient interface {
	GetStatus(
		ctx context.Context,
		req *mwanv1.GetStatusRequest,
	) (*mwanv1.GetStatusResponse, error)
	GetForwardingStatus(
		ctx context.Context,
		req *mwanv1.GetForwardingStatusRequest,
	) (*mwanv1.GetForwardingStatusResponse, error)
	GetOVSRules(
		ctx context.Context,
		req *mwanv1.GetOVSRulesRequest,
	) (*mwanv1.GetOVSRulesResponse, error)
	GetCardMetrics(
		ctx context.Context,
		req *mwanv1.GetCardMetricsRequest,
	) (*mwanv1.GetCardMetricsResponse, error)
	GetBGPStatus(
		ctx context.Context,
		req *mwanv1.GetBGPStatusRequest,
	) (*mwanv1.GetBGPStatusResponse, error)
	GetConfigState(
		ctx context.Context,
		req *mwanv1.GetConfigStateRequest,
	) (*mwanv1.GetConfigStateResponse, error)
	GetSystemInfo(
		ctx context.Context,
		req *mwanv1.GetSystemInfoRequest,
	) (*mwanv1.GetSystemInfoResponse, error)
}

// ControlClient defines route control, ping, and
// live event streaming RPCs on mwan-daemon.
type ControlClient interface {
	AnnounceRoutes(
		ctx context.Context,
		req *mwanv1.AnnounceRoutesRequest,
	) (*mwanv1.AnnounceRoutesResponse, error)
	WithdrawRoutes(
		ctx context.Context,
		req *mwanv1.WithdrawRoutesRequest,
	) (*mwanv1.WithdrawRoutesResponse, error)
	Ping(
		ctx context.Context,
		req *mwanv1.PingRequest,
	) (*mwanv1.PingResponse, error)
	WatchEvents(
		ctx context.Context,
		req *mwanv1.WatchEventsRequest,
		onEvent func(*mwanv1.DaemonEvent) error,
	) error
}

// DaemonClient combines read-only queries and
// control RPCs for mwan-cli subcommands.
type DaemonClient interface {
	QueryClient
	ControlClient
}

// Dialer opens a DaemonClient session for target,
// runs callback, and closes the transport session
// when callback returns.
type Dialer interface {
	WithClient(
		ctx context.Context,
		target string,
		callback func(context.Context, DaemonClient) error,
	) error
}
