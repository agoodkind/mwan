package ovs

// Once bridge setup confirms the ports, the OpenFlow installer reads the
// bridge ID and live port numbers. It verifies that ID on the OpenFlow socket
// and sends a bundle when the rules or groups need an update.

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"net"
	"os"
	"slices"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
	"goodkind.io/mwan/gateway/internal/wanstate"
)

func installOpenFlow(
	ctx context.Context,
	database databaseClient,
	config ovsconfig.Config,
	health map[string]wanstate.MemberHealth,
	refreshTable0 bool,
) error {
	operations, results, err := selectRows(
		ctx,
		database,
		new(interfaceRow),
		new(portRow),
		new(bridgeRow),
	)
	if err != nil {
		return err
	}

	interfaces, err := decodeRows[interfaceRow](ctx, database, operations, results)
	if err != nil {
		return err
	}

	ports, err := decodeRows[portRow](ctx, database, operations, results)
	if err != nil {
		return err
	}

	bridges, err := decodeRows[bridgeRow](ctx, database, operations, results)
	if err != nil {
		return err
	}

	bridge, err := readOpenFlowBridge(ctx, bridges, config.Bridge)
	if err != nil {
		return err
	}

	numbers := bridgePortNumbers(bridge, ports, interfaces, config.Ports)

	return withSwitch(
		ctx,
		config.OpenFlow.Socket,
		*bridge.DatapathID,
		func(conn net.Conn, installed *installedEntries) error {
			return installOnSwitch(
				ctx,
				conn,
				config.OpenFlow,
				numbers,
				health,
				*installed,
				refreshTable0,
			)
		},
	)
}

func bridgePortNumbers(
	bridge *bridgeRow,
	ports []*portRow,
	interfaces []*interfaceRow,
	configured []ovsconfig.Port,
) map[string]uint32 {
	members := make(map[string]bool)

	for _, port := range ports {
		if slices.Contains(bridge.Ports, port.UUID) {
			for _, id := range port.Interfaces {
				members[id] = true
			}
		}
	}

	names := make(map[string]bool, len(configured))
	for _, port := range configured {
		names[port.Name] = true
	}

	numbers := make(map[string]uint32)

	for _, device := range interfaces {
		if members[device.UUID] && names[device.Name] && device.OpenFlow != nil &&
			*device.OpenFlow > 0 &&
			*device.OpenFlow <= math.MaxUint32 {
			numbers[device.Name] = uint32(*device.OpenFlow)
		}
	}

	return numbers
}

func startUpdateTimeout(
	parent context.Context,
	timeout time.Duration,
) (context.Context, context.CancelFunc) {
	if timeout <= 0 {
		return parent, func() {}
	}

	return context.WithTimeout(parent, timeout)
}

func finishOpenFlowError(
	parent context.Context,
	updateCtx context.Context,
	notifySlow func(),
	err error,
) error {
	if err == nil {
		return nil
	}

	if errors.Is(context.Cause(updateCtx), context.DeadlineExceeded) ||
		errors.Is(err, context.DeadlineExceeded) ||
		errors.Is(err, os.ErrDeadlineExceeded) {
		if notifySlow != nil {
			notifySlow()
		}

		if !errors.Is(err, context.DeadlineExceeded) {
			slog.ErrorContext(updateCtx, "OpenFlow update timed out", "err", err)

			return errors.Join(context.DeadlineExceeded, err)
		}

		return err
	}

	if parent.Err() != nil {
		return err
	}

	if !isOVSRejection(err) && isSocketCloseError(err) {
		if notifySlow != nil {
			notifySlow()
		}

		slog.ErrorContext(updateCtx, "OpenFlow socket closed during update", "err", err)
	}

	return err
}

func checkExistingOpenFlowBridge(
	parent context.Context,
	bridge bridgeRow,
	config *ovsconfig.OpenFlowConfig,
	notifySlow func(),
) error {
	if bridge.DatapathID == nil {
		slog.ErrorContext(
			parent,
			"OVSDB did not report a datapath ID",
			"bridge",
			bridge.Name,
			"err",
			errOpenFlowBridge,
		)

		return fmt.Errorf(
			"%w: OVSDB did not report a datapath ID for %q",
			errOpenFlowBridge,
			bridge.Name,
		)
	}

	ctx, cancel := startUpdateTimeout(
		parent,
		time.Duration(config.UpdateTimeoutMillis)*time.Millisecond,
	)
	defer cancel()

	err := withSwitch(
		ctx,
		config.Socket,
		*bridge.DatapathID,
		func(net.Conn, *installedEntries) error {
			return nil
		},
	)

	return finishOpenFlowError(parent, ctx, notifySlow, err)
}

func readOpenFlowBridge(
	ctx context.Context,
	bridges []*bridgeRow,
	bridgeName string,
) (*bridgeRow, error) {
	for _, bridge := range bridges {
		if bridge.Name == bridgeName && bridge.DatapathID != nil {
			return bridge, nil
		}
	}

	slog.ErrorContext(
		ctx,
		"OVSDB did not report a datapath ID",
		"bridge",
		bridgeName,
		"err",
		errOpenFlowBridge,
	)

	return nil, fmt.Errorf(
		"%w: OVSDB did not report a datapath ID for %q",
		errOpenFlowBridge,
		bridgeName,
	)
}

func withSwitch(
	ctx context.Context,
	socket string,
	bridgeID string,
	apply func(net.Conn, *installedEntries) error,
) error {
	var dialer net.Dialer
	conn, err := dialer.DialContext(ctx, "unix", socket)
	if err != nil {
		slog.ErrorContext(ctx, "OpenFlow connection failed", "socket", socket, "err", err)

		return fmt.Errorf("connect to OpenFlow socket %s: %w", socket, err)
	}

	defer func() {
		if closeErr := conn.Close(); closeErr != nil {
			slog.DebugContext(ctx, "OpenFlow connection close failed", "err", closeErr)
		}
	}()

	deadline, _ := ctx.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		slog.ErrorContext(ctx, "OpenFlow deadline failed", "err", err)

		return fmt.Errorf("set OpenFlow deadline: %w", err)
	}

	stop := context.AfterFunc(
		ctx,
		func() {
			if closeErr := conn.Close(); closeErr != nil && !errors.Is(closeErr, net.ErrClosed) {
				slog.DebugContext(ctx, "OpenFlow cancellation close failed", "err", closeErr)
			}
		},
	)
	defer stop()

	var installed installedEntries
	if err := checkOpenFlowBridge(ctx, conn, bridgeID, &installed.references); err != nil {
		return err
	}

	return apply(conn, &installed)
}

// In NVIDIA OVS 3.6.0038, an ARP packet can match an explicit tunnel output
// rule before the peer address is learned. That packet fails tnl_neigh_lookup
// in ofproto-dpif-xlate.c and returns at line 4074, skipping recording
// XC_TNL_NEIGH at line 4080. When the tunnel peer address arrives,
// ofproto-dpif-xlate-cache.c runs selective revalidation at line 478 with
// reason REV_RECONFIGURE. The cached actions:drop entry lacks XC_TNL_NEIGH
// and stays marked valid, while 1-second ARP retries keep resetting its
// 10-second idle timer. Applying one harmless mwan-owned rule update in
// table 0 makes OVS re-translate table-0 entries and evict any stuck
// actions:drop entry.
func table0RefreshFlow(flows []*openflow15.FlowMod) *openflow15.FlowMod {
	for _, flow := range flows {
		if flow.TableId != 0 || flow.Cookie&mwanFlowMask != mwanFlowCookie {
			continue
		}

		refresh := openflow15.NewFlowMod()
		refresh.Cookie = flow.Cookie
		refresh.CookieMask = ^uint64(0)
		refresh.TableId = flow.TableId
		refresh.Command = openflow15.FC_MODIFY_STRICT
		refresh.Priority = flow.Priority
		refresh.Flags = flow.Flags &^ openflow15.FF_RESET_COUNTS
		refresh.Match = flow.Match
		refresh.Instructions = flow.Instructions

		return refresh
	}

	return nil
}

func installOnSwitch(
	ctx context.Context,
	conn net.Conn,
	config *ovsconfig.OpenFlowConfig,
	numbers map[string]uint32,
	health map[string]wanstate.MemberHealth,
	installed installedEntries,
	refreshTable0 bool,
) error {
	readInstalledFlows := readManagedFlows

	var translations *installedEntries
	if len(referencedMappings(config)) > 0 {
		readInstalledFlows = readFlows
		translations = &installed
		installed.dependencies = make(map[uint32][]bucketProgram)
	}

	var err error
	installed.flows, err = readInstalledFlows(ctx, conn)
	if err != nil {
		return err
	}

	installed.groups, err = readGroups(ctx, conn, translations)
	if err != nil {
		return err
	}

	flows, groups, err := compileOpenFlow(ctx, config, numbers, health, installed)
	if err != nil {
		return err
	}

	same, err := rulesMatch(installed.flows, flows[1:])
	if err != nil {
		return err
	}

	var refresh *openflow15.FlowMod
	if same && refreshTable0 {
		refresh = table0RefreshFlow(flows[1:])
	}

	changes, err := groupChanges(installed.groups, groups)
	if err != nil || (same && len(changes) == 0 && refresh == nil) {
		return err
	}

	ruleNames, err := ovsconfig.RuleCookies(config.Flows)
	if err != nil {
		failure := fmt.Errorf("identify configured OpenFlow rules: %w", err)
		slog.ErrorContext(ctx, "OpenFlow rule identification failed", "err", failure)

		return failure
	}

	if !same && translations == nil {
		if err := checkForeignFlowConflicts(ctx, conn, installed.flows, flows[1:]); err != nil {
			return err
		}
	}

	if err := checkGroupDeletionReferences(ctx, conn, flows[1:], changes, ruleNames); err != nil {
		return err
	}

	if same {
		if refresh != nil {
			flows = []*openflow15.FlowMod{refresh}
		} else {
			flows = nil
		}
	}

	return replaceEntries(ctx, conn, flows, changes, ruleNames)
}
