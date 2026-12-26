package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"strings"

	"github.com/spf13/cobra"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/proto"

	"goodkind.io/mwan/cli/internal/version"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
)

// pingFlags stores per-invocation options parsed by the ping subcommand
// before building a PingRequest RPC message.
type pingFlags struct {
	bindInterface  string
	count          int32
	timeoutSeconds int32
}

// routeActionResult wraps the common fields returned by AnnounceRoutes
// and WithdrawRoutes so both subcommands share Result presentation and error
// checks.
type routeActionResult struct {
	action  string
	message proto.Message
	success bool
	errMsg  string
}

// newStatusCommand builds the status subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.GetStatus
//   - writeStatus (format.go)
//
// What it does:
//  1. Defines the status command without args.
//  2. Requests overall gateway status over gRPC.
//  3. Writes text or JSON output.
func newStatusCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show overall gateway status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.GetStatus(rpcCtx, &mwanv1.GetStatusRequest{})
					if err != nil {
						slog.Error("GetStatus RPC failed", "err", err)

						return fmt.Errorf("get status: %w", err)
					}

					return flags.presentResult(cmd.OutOrStdout(), statusResult{resp: resp})
				},
			)
		},
	}
}

// newForwardingCommand builds the forwarding
// subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.GetForwardingStatus
//   - writeForwarding (format.go)
//
// What it does:
//  1. Defines the forwarding command.
//  2. Fetches IPv4 and IPv6 forwarding state.
//  3. Writes text or JSON output.
func newForwardingCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "forwarding",
		Short: "Show IPv4 and IPv6 forwarding state",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.GetForwardingStatus(
						rpcCtx,
						&mwanv1.GetForwardingStatusRequest{},
					)
					if err != nil {
						slog.Error("GetForwardingStatus RPC failed", "err", err)

						return fmt.Errorf("get forwarding status: %w", err)
					}

					return flags.presentResult(cmd.OutOrStdout(), forwardingResult{resp: resp})
				},
			)
		},
	}
}

// newOVSRulesCommand builds the ovs-rules
// subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.GetOVSRules
//   - writeOVSRules (format.go)
//
// What it does:
//  1. Defines the ovs-rules command.
//  2. Fetches OVS bridge rules and flow counters.
//  3. Writes text or JSON output.
func newOVSRulesCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "ovs-rules",
		Short: "Show OVS dataplane rules and counters",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.GetOVSRules(rpcCtx, &mwanv1.GetOVSRulesRequest{})
					if err != nil {
						slog.Error("GetOVSRules RPC failed", "err", err)

						return fmt.Errorf("get OVS rules: %w", err)
					}

					return flags.presentResult(cmd.OutOrStdout(), ovsRulesResult{resp: resp})
				},
			)
		},
	}
}

// newBGPCommand builds the bgp parent command.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - newBGPStatusCommand (commands.go)
//   - newBGPRouteActionCommand (commands.go)
//   - MwanDaemonClient.AnnounceRoutes
//   - MwanDaemonClient.WithdrawRoutes
//
// What it does:
//  1. Creates the bgp command group.
//  2. Attaches status, announce, and withdraw
//     subcommands.
func newBGPCommand(opts Options, flags *globalFlags) *cobra.Command {
	bgpCmd := &cobra.Command{
		Use:   "bgp",
		Short: "Inspect and control BGP route announcements",
	}

	bgpCmd.AddCommand(
		newBGPStatusCommand(opts, flags),
		newBGPRouteActionCommand(
			opts,
			flags,
			"announce",
			"Announce BGP routes from this gateway",
			func(
				rpcCtx context.Context,
				client mwanv1.MwanDaemonClient,
			) (routeActionResult, error) {
				resp, err := client.AnnounceRoutes(rpcCtx, &mwanv1.AnnounceRoutesRequest{})
				if err != nil {
					slog.Error("AnnounceRoutes RPC failed", "err", err)

					return routeActionResult{}, fmt.Errorf("announce routes: %w", err)
				}

				return routeActionResult{
					action:  "announce",
					message: resp,
					success: resp.GetSuccess(),
					errMsg:  resp.GetError(),
				}, nil
			},
		),
		newBGPRouteActionCommand(
			opts,
			flags,
			"withdraw",
			"Withdraw BGP routes from this gateway",
			func(
				rpcCtx context.Context,
				client mwanv1.MwanDaemonClient,
			) (routeActionResult, error) {
				resp, err := client.WithdrawRoutes(rpcCtx, &mwanv1.WithdrawRoutesRequest{})
				if err != nil {
					slog.Error("WithdrawRoutes RPC failed", "err", err)

					return routeActionResult{}, fmt.Errorf("withdraw routes: %w", err)
				}

				return routeActionResult{
					action:  "withdraw",
					message: resp,
					success: resp.GetSuccess(),
					errMsg:  resp.GetError(),
				}, nil
			},
		),
	)

	return bgpCmd
}

// newBGPStatusCommand builds the bgp status
// subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newBGPCommand (commands.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.GetBGPStatus
//   - writeBGPStatus (format.go)
//
// What it does:
//  1. Defines the bgp status command.
//  2. Fetches BGP peer and route status.
//  3. Writes text or JSON output.
func newBGPStatusCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "status",
		Short: "Show BGP announcement and peer session status",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.GetBGPStatus(rpcCtx, &mwanv1.GetBGPStatusRequest{})
					if err != nil {
						slog.Error("GetBGPStatus RPC failed", "err", err)

						return fmt.Errorf("get BGP status: %w", err)
					}

					return flags.presentResult(cmd.OutOrStdout(), bgpStatusResult{resp: resp})
				},
			)
		},
	}
}

// newBGPRouteActionCommand builds a BGP announce
// or withdraw subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newBGPCommand (commands.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - actionFn
//   - writeRouteAction (format.go)
//
// What it does:
//  1. Defines the announce or withdraw command.
//  2. Runs the route RPC and formats the reply.
//  3. Returns ErrRemoteOperationFailed if the
//     daemon reports failure.
func newBGPRouteActionCommand(
	opts Options,
	flags *globalFlags,
	action string,
	short string,
	actionFn func(context.Context, mwanv1.MwanDaemonClient) (routeActionResult, error),
) *cobra.Command {
	return &cobra.Command{
		Use:   action,
		Short: short,
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					res, err := actionFn(rpcCtx, client)
					if err != nil {
						return err
					}

					if err := flags.presentResult(cmd.OutOrStdout(), res); err != nil {
						return err
					}

					if !res.success {
						opErr := fmt.Errorf("%w: %s", ErrRemoteOperationFailed, res.errMsg)
						slog.Error("daemon rejected BGP action", "action", action, "err", opErr)

						return opErr
					}

					return nil
				},
			)
		},
	}
}

// newPingCommand builds the ping subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.Ping
//   - writePing (format.go)
//
// What it does:
//  1. Binds bind-interface, count, and
//     timeout-seconds flags.
//  2. Rejects empty targets or negative counts
//     and timeouts.
//  3. Calls Ping on mwan-daemon and writes output.
func newPingCommand(opts Options, flags *globalFlags) *cobra.Command {
	pFlags := &pingFlags{
		bindInterface:  "",
		count:          0,
		timeoutSeconds: 0,
	}

	cmd := &cobra.Command{
		Use:   "ping <target>",
		Short: "Run a diagnostic ping from mwan-daemon",
		Args:  cobra.ExactArgs(1),
		RunE: func(cmd *cobra.Command, args []string) error {
			target := strings.TrimSpace(args[0])
			if target == "" {
				slog.Error("empty ping target argument", "err", ErrEmptyPingTarget)

				return ErrEmptyPingTarget
			}

			if pFlags.count < 0 {
				err := fmt.Errorf("%w: %d", ErrInvalidPingCount, pFlags.count)
				slog.Error("negative ping count", "count", pFlags.count, "err", err)

				return err
			}

			if pFlags.timeoutSeconds < 0 {
				err := fmt.Errorf("%w: %d", ErrInvalidPingTimeout, pFlags.timeoutSeconds)
				slog.Error(
					"negative ping timeout",
					"timeout_seconds",
					pFlags.timeoutSeconds,
					"err",
					err,
				)

				return err
			}

			req := &mwanv1.PingRequest{
				Target:         target,
				BindInterface:  pFlags.bindInterface,
				Count:          pFlags.count,
				TimeoutSeconds: pFlags.timeoutSeconds,
			}

			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.Ping(rpcCtx, req)
					if err != nil {
						slog.Error("Ping RPC failed", "target", target, "err", err)

						return fmt.Errorf("ping %s: %w", target, err)
					}

					return flags.presentResult(
						cmd.OutOrStdout(),
						pingResult{target: target, resp: resp},
					)
				},
			)
		},
	}

	cmd.Flags().StringVar(
		&pFlags.bindInterface,
		"bind-interface",
		"",
		"Source network interface for ping probes",
	)
	cmd.Flags().Int32Var(
		&pFlags.count,
		"count",
		0,
		"Number of echo requests to send (0 uses daemon default)",
	)
	cmd.Flags().Int32Var(
		&pFlags.timeoutSeconds,
		"timeout-seconds",
		0,
		"Per-probe timeout in seconds (0 uses daemon default)",
	)

	return cmd
}

// newWatchCommand builds the watch subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.WatchEvents
//   - writeDaemonEvent (format.go)
//   - isContextCanceled (commands.go)
//
// What it does:
//  1. Opens a WatchEvents stream without a
//     timeout.
//  2. Writes each DaemonEvent as it arrives.
//  3. Exits cleanly on [io.EOF] or cancellation.
func newWatchCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "watch",
		Short: "Stream live daemon events until interrupted",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				0,
				func(streamCtx context.Context, client mwanv1.MwanDaemonClient) error {
					stream, err := client.WatchEvents(streamCtx, &mwanv1.WatchEventsRequest{})
					if err != nil {
						if isContextCanceled(streamCtx, err) {
							return nil
						}

						slog.Error("WatchEvents RPC failed", "err", err)

						return fmt.Errorf("watch events: %w", err)
					}

					for {
						event, recvErr := stream.Recv()
						if errors.Is(recvErr, io.EOF) {
							return nil
						}

						if recvErr != nil {
							if isContextCanceled(streamCtx, recvErr) {
								return nil
							}

							slog.Error("WatchEvents stream error", "err", recvErr)

							return fmt.Errorf("receive daemon event: %w", recvErr)
						}

						if err := flags.presentStreamEvent(
							cmd.OutOrStdout(),
							daemonEventResult{event: event},
						); err != nil {
							return err
						}
					}
				},
			)
		},
	}
}

// isContextCanceled reports whether err resulted from local context
// cancellation or a gRPC Canceled status during streaming shutdown.
func isContextCanceled(ctx context.Context, err error) bool {
	if errors.Is(err, context.Canceled) || ctx.Err() != nil {
		return true
	}

	return status.Code(err) == codes.Canceled
}

// newConfigStateCommand builds the config-state
// subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.GetConfigState
//   - writeConfigState (format.go)
//
// What it does:
//  1. Defines the config-state command.
//  2. Fetches active hash and per-file manifest.
//  3. Writes text or JSON output.
func newConfigStateCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "config-state",
		Short: "Show active gateway configuration hash and manifest",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.GetConfigState(rpcCtx, &mwanv1.GetConfigStateRequest{})
					if err != nil {
						slog.Error("GetConfigState RPC failed", "err", err)

						return fmt.Errorf("get config state: %w", err)
					}

					return flags.presentResult(cmd.OutOrStdout(), configStateResult{resp: resp})
				},
			)
		},
	}
}

// newSystemInfoCommand builds the system-info
// subcommand.
//
// Callstack: start > cli > [command] > gRPC
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - withClient (cli.go, in RunE)
//   - MwanDaemonClient.GetSystemInfo
//   - writeSystemInfo (format.go)
//
// What it does:
//  1. Defines the system-info command.
//  2. Fetches host uptime, load, memory, and
//     disk stats.
//  3. Writes text or JSON output.
func newSystemInfoCommand(opts Options, flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "system-info",
		Short: "Show gateway host resource usage and uptime",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return withClient(
				cmd,
				opts,
				flags,
				flags.timeout,
				func(rpcCtx context.Context, client mwanv1.MwanDaemonClient) error {
					resp, err := client.GetSystemInfo(rpcCtx, &mwanv1.GetSystemInfoRequest{})
					if err != nil {
						slog.Error("GetSystemInfo RPC failed", "err", err)

						return fmt.Errorf("get system info: %w", err)
					}

					return flags.presentResult(cmd.OutOrStdout(), systemInfoResult{resp: resp})
				},
			)
		},
	}
}

// newVersionCommand builds the local version
// subcommand.
//
// Callstack: start > cli > [command]
//
// Called by:
//
//	newRootCommand (cli.go)
//
// Calls:
//   - version.Current (version.go)
//   - writeVersion (format.go)
//
// What it does:
//  1. Defines the local version command.
//  2. Writes build metadata without dialing
//     mwan-daemon.
func newVersionCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show mwan-cli build version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return flags.presentResult(
				cmd.OutOrStdout(),
				versionResult{meta: version.Current()},
			)
		},
	}
}
