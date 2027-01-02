package gateway

// BGP manual control wraps WithdrawRoutes and
// AnnounceRoutes gRPC RPCs, and journal reading
// inspects recent mwan-daemon systemd logs.
//
// Example:
//
//	client.WithdrawRoutes(ctx) latches manual BGP
//	withdrawal on mwan-daemon over gRPC.

import (
	"context"
	"errors"
	"fmt"
	"strconv"

	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

const defaultJournalLines = 200

var (
	errWithdrawRoutesRejected = errors.New("mwan-daemon WithdrawRoutes returned failure")
	errAnnounceRoutesRejected = errors.New("mwan-daemon AnnounceRoutes returned failure")
)

// WithdrawRoutes calls WithdrawRoutes over gRPC
// to latch manual BGP route withdrawal.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	verifyManualBGPWithdrawAnnounce (ops/grpc_withdraw_bgp.go)
//
// What it does:
//  1. Sends WithdrawRoutesRequest to mwan-daemon.
//  2. Returns an error when the RPC fails or
//     reports success=false.
//
// Example:
//
//	Returns nil when mwan-daemon withdraws default
//	routes and latches manual withdrawal.
func (c *Client) WithdrawRoutes(ctx context.Context) error {
	resp, err := c.rpc.WithdrawRoutes(ctx, &mwanv1.WithdrawRoutesRequest{})
	if err != nil {
		c.logger.Error("WithdrawRoutes RPC failed", "err", err)

		return fmt.Errorf("WithdrawRoutes: %w", err)
	}

	if !resp.GetSuccess() {
		c.logger.Error(
			"WithdrawRoutes rejected by daemon",
			"reason",
			resp.GetError(),
			"err",
			errWithdrawRoutesRejected,
		)

		return fmt.Errorf("%w: %s", errWithdrawRoutesRejected, resp.GetError())
	}

	return nil
}

// AnnounceRoutes calls AnnounceRoutes over gRPC
// to clear manual BGP route withdrawal when
// readiness checks pass.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	verifyManualBGPWithdrawAnnounce (ops/grpc_withdraw_bgp.go)
//
// What it does:
//  1. Sends AnnounceRoutesRequest to mwan-daemon.
//  2. Returns an error when the RPC fails or
//     reports success=false.
//
// Example:
//
//	Returns nil when mwan-daemon resumes BGP
//	default route announcement.
func (c *Client) AnnounceRoutes(ctx context.Context) error {
	resp, err := c.rpc.AnnounceRoutes(ctx, &mwanv1.AnnounceRoutesRequest{})
	if err != nil {
		c.logger.Error("AnnounceRoutes RPC failed", "err", err)

		return fmt.Errorf("AnnounceRoutes: %w", err)
	}

	if !resp.GetSuccess() {
		c.logger.Error(
			"AnnounceRoutes rejected by daemon",
			"reason",
			resp.GetError(),
			"err",
			errAnnounceRoutesRejected,
		)

		return fmt.Errorf("%w: %s", errAnnounceRoutesRejected, resp.GetError())
	}

	return nil
}

// ReadDaemonJournal reads the most recent lines
// of mwan-daemon systemd journal output over SSH.
//
// Exception: fieldtest uses SSH here because gRPC
// does not expose raw systemd journal logs.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	verifyBGRNegotiationAction (ops/gr_negotiation_bgp.go)
//
// What it does:
//  1. Defaults non-positive line counts to 200.
//  2. Runs sudo journalctl -u mwan-daemon -n
//     <lines> --no-pager over SSH.
//
// Example:
//
//	ReadDaemonJournal(ctx, 200) returns the last
//	200 mwan-daemon log lines.
func (c *Client) ReadDaemonJournal(ctx context.Context, lines int) (string, error) {
	if lines <= 0 {
		lines = defaultJournalLines
	}

	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(
		nil,
		"sudo",
		"journalctl",
		"-u",
		daemonUnit,
		"-n",
		strconv.Itoa(lines),
		"--no-pager",
	)
	if err != nil {
		return "", err
	}

	return string(output), nil
}
