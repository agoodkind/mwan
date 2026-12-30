package ovs

// A separate OpenFlow connection detects switch
// restarts while the daemon waits for events. A new
// connection increments the generation and triggers
// full rule reinstallation. Reinstalling rules also
// restores forwarding after NVIDIA DOCA offload
// crashes, including an IPv6 tracking table
// overflow above 2,550 active destinations
// (MWAN-884, MWAN-690). Only a successful update on
// the current generation marks forwarding ready.
//
// Keep switch-restart recovery permanently. Track
// fixing the NVIDIA IPv6 tracking table limit under
// MWAN-884 and MWAN-887.
//
// Example:
//
//	When ovs-vswitchd restarts after a crash, the
//	monitor reconnects, increments the generation,
//	and requests a full br-mwan rule reapply.

import (
	"context"
	"fmt"
	"log/slog"
	"net"
	"sync"
	"time"

	"antrea.io/libOpenflow/openflow15"

	"goodkind.io/mwan/daemon/internal/wanstate"
)

type monitorTarget struct {
	database     string
	bridge       string
	socket       string
	timeout      time.Duration
	pollInterval time.Duration
	reconnectMax time.Duration
	translations bool
	bfd          bool
}

type switchMonitor struct {
	target     monitorTarget
	cancel     context.CancelFunc
	done       chan struct{}
	mu         sync.Mutex
	connected  bool
	lost       bool
	generation uint64
	applied    bool
	health     map[string]wanstate.MemberHealth
	watch      *tableWatch
	eventRev   uint64
}

func (m *switchMonitor) transition(connected bool, watch *tableWatch) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.connected = connected
	m.watch = watch
	if !connected {
		m.lost = true
	}

	m.generation++
	m.applied = false
	m.health = nil
}

func (m *switchMonitor) begin() (generation uint64, disconnected bool, watch *tableWatch) {
	m.mu.Lock()
	defer m.mu.Unlock()
	lost := m.lost
	m.lost = false

	return m.generation, lost, m.watch
}

func (m *switchMonitor) acknowledgeReconnect() {
	m.mu.Lock()
	if m.connected {
		m.lost = false
	}

	m.mu.Unlock()
}

func (m *switchMonitor) finish(
	generation uint64,
	health map[string]wanstate.MemberHealth,
	success bool,
) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.applied = success && m.connected && generation == m.generation
	if m.applied {
		m.health = health
	} else {
		m.health = nil
	}
}

func (m *switchMonitor) report() (map[string]wanstate.MemberHealth, bool) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.health, m.applied
}

func (m *switchMonitor) recordEvent() {
	m.mu.Lock()
	m.eventRev++
	m.mu.Unlock()
}

func (m *switchMonitor) status() (
	generation uint64,
	connected bool,
	lost bool,
	applied bool,
	watchRev uint64,
) {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.generation, m.connected, m.lost, m.applied, m.eventRev + m.watch.currentRevision()
}

func (m *switchMonitor) isAppliedFor(generation uint64) bool {
	m.mu.Lock()
	defer m.mu.Unlock()

	return m.applied && m.connected && m.generation == generation
}

type listenFunc func(monitorTarget, context.Context, func(*tableWatch), func(string)) error

func (m *switchMonitor) run(
	ctx context.Context,
	request func(string),
	after func(time.Duration) <-chan time.Time,
	listen listenFunc,
) {
	pollInterval := m.target.pollInterval
	reconnectMax := m.target.reconnectMax
	delay := min(pollInterval, m.target.timeout)

	for ctx.Err() == nil {
		connected := false
		err := listen(
			m.target,
			ctx,
			func(watch *tableWatch) {
				connected = true
				m.transition(true, watch)
				if request != nil {
					request("OpenFlow monitor connected")
				}
			},
			func(reason string) {
				m.recordEvent()
				if request != nil {
					request(reason)
				}
			},
		)
		if connected {
			m.transition(false, nil)
		}

		if ctx.Err() != nil {
			return
		}

		if connected {
			if request != nil {
				request("OpenFlow monitor disconnected")
			}

			delay = min(pollInterval, m.target.timeout)
		}

		slog.DebugContext(
			ctx,
			"OpenFlow monitor will reconnect",
			"bridge",
			m.target.bridge,
			"err",
			err,
			"delay",
			delay,
		)
		select {
		case <-ctx.Done():
			return
		case <-after(delay):
		}

		delay = min(delay+delay, m.target.timeout, reconnectMax)
	}
}

func (target monitorTarget) listen(
	ctx context.Context,
	connected func(*tableWatch),
	request func(string),
) error {
	setup, cancel := context.WithTimeout(ctx, target.timeout)
	defer cancel()
	var dialer net.Dialer
	conn, err := dialer.DialContext(setup, "unix", target.socket)
	if err != nil {
		slog.DebugContext(
			ctx,
			"OpenFlow monitor connection failed",
			"socket",
			target.socket,
			"err",
			err,
		)

		return fmt.Errorf("connect OpenFlow monitor: %w", err)
	}

	defer func() { _ = conn.Close() }()
	stop := context.AfterFunc(ctx, func() { _ = conn.Close() })
	defer stop()
	deadline, _ := setup.Deadline()
	if err := conn.SetDeadline(deadline); err != nil {
		if !canceledOpenFlowIO(ctx, err) {
			slog.ErrorContext(
				ctx,
				"OpenFlow monitor deadline failed",
				"socket",
				target.socket,
				"err",
				err,
			)
		}

		return fmt.Errorf("set OpenFlow monitor handshake deadline: %w", err)
	}

	var watch *tableWatch
	if target.translations {
		watch = new(tableWatch)
		watch.conn = conn
		watch.done = make(chan struct{})
		watch.request = request
		defer close(watch.done)
	}

	database, err := connect(setup, target.database)
	if err != nil {
		return err
	}

	if target.bfd {
		defer database.Close()
		stopBFD := watchBFD(database, conn, target.pollInterval, request)
		defer stopBFD()
	}

	err = target.verify(setup, database, conn, watch)
	if !target.bfd {
		database.Close()
	}

	if err != nil {
		return err
	}

	cancel()
	if err := conn.SetDeadline(time.Time{}); err != nil {
		if !canceledOpenFlowIO(ctx, err) {
			slog.ErrorContext(
				ctx,
				"OpenFlow monitor deadline failed",
				"socket",
				target.socket,
				"err",
				err,
			)
		}

		return fmt.Errorf("clear OpenFlow monitor handshake deadline: %w", err)
	}

	connected(watch)

	return monitorMessages(ctx, conn, watch)
}

func monitorMessages(ctx context.Context, conn net.Conn, watch *tableWatch) error {
	for {
		header, frame, err := readOpenFlow(ctx, conn)
		if err != nil {
			return err
		}

		if watch != nil {
			if err := watch.observe(header, frame); err != nil {
				return err
			}
		}

		if header.Type == openflow15.Type_EchoRequest {
			frame[1] = openflow15.Type_EchoReply
			if err := writeOpenFlow(ctx, conn, frame); err != nil {
				return err
			}
		}
	}
}

func (target monitorTarget) verify(
	ctx context.Context,
	database databaseClient,
	conn net.Conn,
	watch *tableWatch,
) error {
	var rows []*bridgeRow
	if err := readRows(ctx, database, &rows); err != nil {
		return err
	}

	bridge, err := readOpenFlowBridge(ctx, rows, target.bridge)
	if err != nil {
		return err
	}

	if err := checkOpenFlowBridge(ctx, conn, *bridge.DatapathID, new([256]byte)); err != nil {
		return err
	}

	if watch == nil {
		return nil
	}

	watch.bridge = *bridge.DatapathID

	return watch.subscribe(ctx)
}
