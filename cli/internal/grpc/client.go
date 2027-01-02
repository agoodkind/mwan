// Package grpcclient implements the gRPC
// transport adapter for mwan-cli.
package grpcclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"

	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/status"

	"goodkind.io/mwan/cli/internal/cli"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

// Dialer opens gRPC client connections to
// mwan-daemon using configured dial options.
type Dialer struct {
	dialOptions []grpc.DialOption
}

// NewDialer creates a gRPC dialer with optional
// custom dial options.
//
// Callstack: start > [gRPC dialer] > cli
//
// Called by:
//
//	main (cmd/mwan-cli/main.go)
//
// What it does:
//  1. Stores any caller-supplied gRPC dial
//     options on the returned Dialer.
//  2. Falls back to insecure transport
//     credentials when Open dials with no custom
//     options.
//
// Example:
//
//	mwan-cli constructs NewDialer() at process
//	startup and passes it to cli.RunProcess.
func NewDialer(opts ...grpc.DialOption) *Dialer {
	return &Dialer{
		dialOptions: append([]grpc.DialOption(nil), opts...),
	}
}

// WithClient dials target over Unix socket or
// TCP, invokes callback with a gRPC-backed
// DaemonClient, and closes the connection.
//
// Callstack: start > cli > command > [gRPC]
//
// Called by:
//
//	withClient (cli/internal/cli/cli.go)
//
// Calls:
//   - grpc.NewClient
//   - mwanv1.NewMwanDaemonClient
//   - callback
//
// What it does:
//  1. Applies insecure credentials when no dial
//     options were configured.
//  2. Opens a gRPC client connection to target.
//  3. Invokes callback and closes the connection
//     before returning.
//
// Example:
//
//	target: "unix:///run/mwan-daemon.sock"
//	callback receives a connected DaemonClient.
func (d *Dialer) WithClient(
	ctx context.Context,
	target string,
	callback func(context.Context, cli.DaemonClient) error,
) error {
	dialOpts := d.dialOptions
	if len(dialOpts) == 0 {
		dialOpts = []grpc.DialOption{
			grpc.WithTransportCredentials(insecure.NewCredentials()),
		}
	}

	conn, err := grpc.NewClient(target, dialOpts...)
	if err != nil {
		slog.Error("failed to dial mwan-daemon", "target", target, "err", err)

		return fmt.Errorf("dial mwan-daemon %s: %w", target, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.Warn("failed to close gRPC connection", "target", target, "err", closeErr)
		}
	}()

	client := &grpcClient{
		client: mwanv1.NewMwanDaemonClient(conn),
	}

	return callback(ctx, client)
}

type grpcClient struct {
	client mwanv1.MwanDaemonClient
}

func (c *grpcClient) GetStatus(
	ctx context.Context,
	req *mwanv1.GetStatusRequest,
) (*mwanv1.GetStatusResponse, error) {
	resp, err := c.client.GetStatus(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetStatus", err)
	}

	return resp, nil
}

func (c *grpcClient) GetForwardingStatus(
	ctx context.Context,
	req *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	resp, err := c.client.GetForwardingStatus(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetForwardingStatus", err)
	}

	return resp, nil
}

func (c *grpcClient) GetOVSRules(
	ctx context.Context,
	req *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	resp, err := c.client.GetOVSRules(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetOVSRules", err)
	}

	return resp, nil
}

func (c *grpcClient) GetCardMetrics(
	ctx context.Context,
	req *mwanv1.GetCardMetricsRequest,
) (*mwanv1.GetCardMetricsResponse, error) {
	resp, err := c.client.GetCardMetrics(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetCardMetrics", err)
	}

	return resp, nil
}

func (c *grpcClient) GetBGPStatus(
	ctx context.Context,
	req *mwanv1.GetBGPStatusRequest,
) (*mwanv1.GetBGPStatusResponse, error) {
	resp, err := c.client.GetBGPStatus(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetBGPStatus", err)
	}

	return resp, nil
}

func (c *grpcClient) AnnounceRoutes(
	ctx context.Context,
	req *mwanv1.AnnounceRoutesRequest,
) (*mwanv1.AnnounceRoutesResponse, error) {
	resp, err := c.client.AnnounceRoutes(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc AnnounceRoutes", err)
	}

	return resp, nil
}

func (c *grpcClient) WithdrawRoutes(
	ctx context.Context,
	req *mwanv1.WithdrawRoutesRequest,
) (*mwanv1.WithdrawRoutesResponse, error) {
	resp, err := c.client.WithdrawRoutes(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc WithdrawRoutes", err)
	}

	return resp, nil
}

func (c *grpcClient) Ping(
	ctx context.Context,
	req *mwanv1.PingRequest,
) (*mwanv1.PingResponse, error) {
	resp, err := c.client.Ping(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc Ping", err)
	}

	return resp, nil
}

func (c *grpcClient) WatchEvents(
	ctx context.Context,
	req *mwanv1.WatchEventsRequest,
	onEvent func(*mwanv1.DaemonEvent) error,
) error {
	stream, err := c.client.WatchEvents(ctx, req)
	if err != nil {
		return mapCanceledError("grpc WatchEvents", err)
	}

	for {
		event, recvErr := stream.Recv()
		if errors.Is(recvErr, io.EOF) {
			return nil
		}

		if recvErr != nil {
			return mapCanceledError("grpc WatchEvents recv", recvErr)
		}

		if err := onEvent(event); err != nil {
			return err
		}
	}
}

func (c *grpcClient) GetConfigState(
	ctx context.Context,
	req *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	resp, err := c.client.GetConfigState(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetConfigState", err)
	}

	return resp, nil
}

func (c *grpcClient) GetSystemInfo(
	ctx context.Context,
	req *mwanv1.GetSystemInfoRequest,
) (*mwanv1.GetSystemInfoResponse, error) {
	resp, err := c.client.GetSystemInfo(ctx, req)
	if err != nil {
		return nil, wrapRPCError("grpc GetSystemInfo", err)
	}

	return resp, nil
}

func wrapRPCError(op string, err error) error {
	slog.Error("gRPC RPC failed", "op", op, "err", err)

	return fmt.Errorf("%s: %w", op, err)
}

func mapCanceledError(op string, err error) error {
	if status.Code(err) == codes.Canceled {
		return context.Canceled
	}

	return wrapRPCError(op, err)
}
