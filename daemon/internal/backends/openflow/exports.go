package openflow

// Exported OpenFlow errors, timeout helpers, rule validation, and preserved
// flow checks used by daemon/internal/dataplane/ovs orchestration.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"time"

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
)

// Exported sentinel errors shared with daemon/internal/dataplane/ovs.
var (
	ErrOpenFlowRejected    = errOpenFlowRejected
	ErrOpenFlowBridge      = errOpenFlowBridge
	ErrMonitorDisconnected = errMonitorDisconnected
	ErrHealthStore         = errHealthStore
)

// StartUpdateTimeout returns a child context bounded by timeout when positive.
//
// What it does:
//  1. Derives a context with timeout when timeout is
//     positive, otherwise a cancelable child context.
//
// Example:
//
//	timeout 5s -> context expiring in 5 seconds
func StartUpdateTimeout(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	return startUpdateTimeout(parent, timeout)
}

// FinishOpenFlowError classifies timeout and socket-close errors after an
// OpenFlow update or bridge check.
//
// What it does:
//  1. Detects context deadline expiration or socket
//     closure and invokes notifySlow when appropriate.
//
// Example:
//
//	expired updateCtx -> wrapped timeout error
func FinishOpenFlowError(
	parent context.Context,
	updateCtx context.Context,
	notifySlow func(),
	isRejection func(error) bool,
	isSocketClose func(error) bool,
	err error,
) error {
	return finishOpenFlowError(parent, updateCtx, notifySlow, isRejection, isSocketClose, err)
}

// ValidateExpressions compiles every flow and group bucket in config using
// temporary port numbers without checking duplicates.
//
// What it does:
//  1. Encodes match and action expressions in config
//     through the client FlowParser.
//
// Example:
//
//	invalid match syntax -> wrapped parse error
func (c *Client) ValidateExpressions(ctx context.Context, config ovsconfig.Config) error {
	return c.ValidateCompiledRules(ctx, config, false)
}

// ValidateCompiledRules compiles every flow and group bucket in config using
// temporary port numbers and optionally rejects duplicate matches.
//
// What it does:
//  1. Compiles every flow and group bucket in config.
//  2. Rejects duplicate keys when checkDuplicates is
//     true.
//
// Example:
//
//	duplicate flow priority -> error
func (c *Client) ValidateCompiledRules(
	ctx context.Context,
	config ovsconfig.Config,
	checkDuplicates bool,
) error {
	if config.OpenFlow == nil {
		return nil
	}

	numbers := make(map[string]uint32, len(config.Ports))
	for index, port := range config.Ports {
		numbers[port.Name] = uint32(index + 1)
	}

	seen := make(map[flowIdentity][]ovsconfig.Flow, len(config.OpenFlow.Flows))

	for _, flow := range config.OpenFlow.Flows {
		if flow.Match.IsEmpty() && len(flow.Actions) == 0 {
			continue
		}

		compiled, err := marshalFlow(ctx, c.parser, flow, numbers)
		if err != nil {
			slog.ErrorContext(ctx, "Invalid OpenFlow rule", "rule", flow.Name, "err", err)

			return fmt.Errorf("compile OpenFlow rule %q: %w", flow.Name, err)
		}

		if !checkDuplicates {
			continue
		}

		key, err := ruleKey(0, compiled.TableId, compiled.Priority, compiled.Match, nil)
		if err != nil {
			slog.ErrorContext(ctx, "Encode OpenFlow rule identity", "rule", flow.Name, "err", err)

			return fmt.Errorf("encode match for OpenFlow rule %q: %w", flow.Name, err)
		}

		if err := checkFlowDuplicate(ctx, seen, flow, key.identity); err != nil {
			return err
		}
	}

	for _, group := range config.OpenFlow.Groups {
		for _, bucket := range group.Buckets {
			if _, err := compileBucket(c.parser, group, bucket, numbers); err != nil {
				slog.ErrorContext(
					ctx,
					"Invalid OpenFlow bucket",
					"group",
					group.ID,
					"bucket",
					bucket.ID,
					"err",
					err,
				)

				return fmt.Errorf(
					"compile OpenFlow group %d bucket %d: %w",
					group.ID,
					bucket.ID,
					err,
				)
			}
		}
	}

	return nil
}

// PreservesManagedConfig reports whether the switch at socket and bridgeID
// already holds managed mwan flows covering every unconditional static rule in
// openFlow.
//
// What it does:
//  1. Connects to the OpenFlow socket and checks the
//     bridge datapath ID and managed flow cookies.
//  2. Reports whether all unconditional static rules are
//     already installed.
//
// Example:
//
//	bridge matching all static rules -> true
func (*Client) PreservesManagedConfig(
	ctx context.Context,
	socket string,
	bridgeID string,
	openFlow *ovsconfig.OpenFlowConfig,
) (bool, error) {
	preserved := false
	err := withSwitch(
		ctx,
		socket,
		bridgeID,
		func(conn net.Conn, _ *installedEntries) error {
			flows, readErr := readManagedFlows(ctx, conn)
			if readErr != nil {
				return readErr
			}

			preserved = switchPreservesManagedConfig(flows, openFlow)

			return nil
		},
	)
	if err != nil {
		return false, err
	}

	return preserved, nil
}

func switchPreservesManagedConfig(
	flows map[flowIdentity]flowContents,
	openFlow *ovsconfig.OpenFlowConfig,
) bool {
	installedCookies := make(map[uint64]struct{}, len(flows))
	for _, entry := range flows {
		if entry.cookie&mwanFlowMask == mwanFlowCookie {
			installedCookies[entry.cookie] = struct{}{}
		}
	}

	if len(installedCookies) == 0 {
		return false
	}

	if openFlow == nil {
		return true
	}

	for _, flow := range openFlow.Flows {
		if flow.Condition != nil || flow.ForEachRoute != nil || flow.Connection != "" {
			continue
		}

		if ovs.FlowHasAnyPlaceholder(flow) {
			continue
		}

		if _, ok := installedCookies[flow.Cookie()]; !ok {
			return false
		}
	}

	return true
}
