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

// routeActionResult carries the common fields returned by AnnounceRoutes
// and WithdrawRoutes so both subcommands share rendering and error checks.
type routeActionResult struct {
	message proto.Message
	success bool
	errMsg  string
}

// newStatusCommand builds the status subcommand that calls GetStatus on
// mwan-daemon and prints gateway role, dataplane, forwarding, provider,
// BGP, and health state to the command output writer.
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

					return writeStatus(cmd.OutOrStdout(), flags.outputFormat, resp)
				},
			)
		},
	}
}

// newForwardingCommand builds the forwarding subcommand that calls
// GetForwardingStatus on mwan-daemon and renders IPv4 and IPv6 forwarding
// states to the command output writer.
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

					return writeForwarding(cmd.OutOrStdout(), flags.outputFormat, resp)
				},
			)
		},
	}
}

// newOVSRulesCommand builds the ovs-rules subcommand that calls GetOVSRules
// on mwan-daemon and prints bridge configuration and flow counters to the
// command output writer.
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

					return writeOVSRules(cmd.OutOrStdout(), flags.outputFormat, resp)
				},
			)
		},
	}
}

// newBGPCommand groups the bgp status, announce, and withdraw subcommands
// under a single cobra parent command.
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
					message: resp,
					success: resp.GetSuccess(),
					errMsg:  resp.GetError(),
				}, nil
			},
		),
	)

	return bgpCmd
}

// newBGPStatusCommand builds the bgp status subcommand that calls
// GetBGPStatus on mwan-daemon and writes peer and announcement state to the
// command output writer.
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

					return writeBGPStatus(cmd.OutOrStdout(), flags.outputFormat, resp)
				},
			)
		},
	}
}

// newBGPRouteActionCommand builds a BGP route mutation subcommand (announce
// or withdraw) that invokes actionFn, prints the response, and returns
// ErrRemoteOperationFailed when the daemon reports success=false.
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

					if err := writeRouteAction(
						cmd.OutOrStdout(),
						flags.outputFormat,
						action,
						res.message,
						res.success,
						res.errMsg,
					); err != nil {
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

// newPingCommand builds the ping subcommand that validates the target
// argument and optional bind interface, count, and timeout flags before
// invoking Ping on mwan-daemon.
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

					return writePing(cmd.OutOrStdout(), flags.outputFormat, target, resp)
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

// newWatchCommand builds the watch subcommand that opens a WatchEvents
// server stream on mwan-daemon and writes each DaemonEvent as it arrives.
// The stream exits cleanly on [io.EOF] or context cancellation.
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

						if err := writeDaemonEvent(
							cmd.OutOrStdout(),
							flags.outputFormat,
							event,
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

// newConfigStateCommand builds the config-state subcommand that calls
// GetConfigState on mwan-daemon and prints the active config hash, last
// change timestamp, and per-file manifest to the command output writer.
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

					return writeConfigState(cmd.OutOrStdout(), flags.outputFormat, resp)
				},
			)
		},
	}
}

// newSystemInfoCommand builds the system-info subcommand that calls
// GetSystemInfo on mwan-daemon and prints host uptime, load, memory, and
// disk statistics to the command output writer.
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

					return writeSystemInfo(cmd.OutOrStdout(), flags.outputFormat, resp)
				},
			)
		},
	}
}

// newVersionCommand builds the local version subcommand that prints stamped
// mwan-cli build metadata without opening any gRPC connection.
func newVersionCommand(flags *globalFlags) *cobra.Command {
	return &cobra.Command{
		Use:   "version",
		Short: "Show mwan-cli build version",
		Args:  cobra.NoArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			return writeVersion(cmd.OutOrStdout(), flags.outputFormat, version.Current())
		},
	}
}
