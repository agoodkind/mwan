package openflow

// A separate OpenFlow connection detects switch
// restarts while the daemon waits for events. A new
// connection increments the generation and triggers
// full rule reinstallation. Only a successful update
// on the current generation marks forwarding ready.
//
// Keep switch-restart recovery permanently.
// Reinstalling rules restores forwarding after any
// switch restart.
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

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/wanstate"
)

// MonitorDB provides the narrow database operations needed by the OpenFlow
// switch monitor.
type MonitorDB interface {
	Close()
	ReadBridgeDPID(ctx context.Context, bridgeName string) (string, error)
	WatchBFD(conn net.Conn, pollInterval time.Duration, request func(string)) func()
}

// MonitorTarget configures a persistent OpenFlow switch monitor connection.
type MonitorTarget struct {
	Bridge       string
	Socket       string
	Timeout      time.Duration
	PollInterval time.Duration
	ReconnectMax time.Duration
	Translations bool
	BFD          bool
	ConnectDB    func(ctx context.Context) (MonitorDB, error)
	Parser       ovs.FlowParser
}

// TableWatch tracks foreign OpenFlow table occupancy across monitor updates.
type TableWatch = tableWatch

// Monitor maintains generation-tracked OpenFlow monitor state.
type Monitor = switchMonitor

// NewMonitor constructs a switch monitor for target.
//
// What it does:
//  1. Copies target fields into an initialized
//     switchMonitor ready for Start.
//
// Example:
//
//	target for bridge br-wan -> *Monitor
func NewMonitor(target MonitorTarget) *Monitor {
	return &switchMonitor{
		target: monitorTarget{
			bridge:       target.Bridge,
			socket:       target.Socket,
			timeout:      target.Timeout,
			pollInterval: target.PollInterval,
			reconnectMax: target.ReconnectMax,
			translations: target.Translations,
			bfd:          target.BFD,
			connectDB:    target.ConnectDB,
			parser:       target.Parser,
		},
		cancel:     nil,
		done:       nil,
		mu:         sync.Mutex{},
		connected:  false,
		lost:       false,
		generation: 0,
		applied:    false,
		health:     nil,
		watch:      nil,
		eventRev:   0,
	}
}

// Target returns the immutable monitor configuration.
//
// What it does:
//  1. Exposes the configured MonitorTarget fields.
//
// Example:
//
//	monitor for br-wan -> MonitorTarget{Bridge: "br-wan"}
func (m *switchMonitor) Target() MonitorTarget {
	return MonitorTarget{
		Bridge:       m.target.bridge,
		Socket:       m.target.socket,
		Timeout:      m.target.timeout,
		PollInterval: m.target.pollInterval,
		ReconnectMax: m.target.reconnectMax,
		Translations: m.target.translations,
		BFD:          m.target.bfd,
		ConnectDB:    m.target.connectDB,
		Parser:       m.target.parser,
	}
}

// ListenFunc connects to the OpenFlow monitor socket and reports table and BFD
// events.
type ListenFunc func(MonitorTarget, context.Context, func(*TableWatch), func(string)) error

// Start begins the background monitor loop until Stop is called.
//
// What it does:
//  1. Creates a cancelable child context and spawns the
//     background reconnect and event loop.
//  2. Uses monitorTarget.listen when listen is nil.
//
// Example:
//
//	nil listen callback -> uses default Unix socket loop
func (m *switchMonitor) Start(
	ctx context.Context,
	request func(string),
	after func(time.Duration) <-chan time.Time,
	listen ListenFunc,
) {
	runCtx, cancel := context.WithCancel(ctx)
	done := make(chan struct{})
	m.cancel = cancel
	m.done = done
	adapt := monitorTarget.listen
	if listen != nil {
		adapt = func(
			_ monitorTarget,
			listenCtx context.Context,
			onWatch func(*tableWatch),
			onEvent func(string),
		) error {
			return listen(m.Target(), listenCtx, onWatch, onEvent)
		}
	}

	go func() {
		defer close(done)
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.ErrorContext(runCtx, "OpenFlow monitor panicked", "err", fmt.Sprint(recovered))
			}
		}()
		m.run(runCtx, request, after, adapt)
	}()
}

// Cancel stops the background monitor context without waiting for exit.
//
// What it does:
//  1. Calls the monitor cancel function when the monitor
//     is running so its goroutine stops reading events.
//
// Example:
//
//	active monitor -> context canceled
func (m *switchMonitor) Cancel() {
	if m != nil && m.cancel != nil {
		m.cancel()
	}
}

// Done returns the channel closed when the monitor loop exits.
//
// What it does:
//  1. Returns the background monitor completion channel,
//     or nil when m is nil.
//
// Example:
//
//	running monitor -> non-nil closed-on-exit channel
func (m *switchMonitor) Done() chan struct{} {
	if m == nil {
		return nil
	}

	return m.done
}

// Transition records a monitor connection state change.
//
// What it does:
//  1. Updates connected state and replaces the active
//     tableWatch under the monitor mutex.
//
// Example:
//
//	disconnected -> connected=false, watch=nil
func (m *switchMonitor) Transition(connected bool, watch *TableWatch) {
	m.transition(connected, watch)
}

// Begin returns the current monitor generation, disconnect flag, and table
// watch.
//
// What it does:
//  1. Captures the current monitor generation, loss flag,
//     and active tableWatch under the mutex.
//
// Example:
//
//	fresh reconnect -> generation=2, disconnected=true
func (m *switchMonitor) Begin() (generation uint64, disconnected bool, watch *TableWatch) {
	return m.begin()
}

// AcknowledgeReconnect clears the pending reconnect marker.
//
// What it does:
//  1. Clears the lost flag under the monitor mutex.
//
// Example:
//
//	after resync -> lost=false
func (m *switchMonitor) AcknowledgeReconnect() {
	m.acknowledgeReconnect()
}

// Finish records the outcome of applying rules for generation.
//
// What it does:
//  1. Stores applied health and marks generation applied
//     when success is true.
//
// Example:
//
//	successful apply -> IsAppliedFor(gen) returns true
func (m *switchMonitor) Finish(
	generation uint64,
	health map[string]wanstate.MemberHealth,
	success bool,
) {
	m.finish(generation, health, success)
}

// Report returns the last applied health map and whether a generation
// succeeded.
//
// What it does:
//  1. Returns a copy of the last applied health map and
//     the applied boolean under the mutex.
//
// Example:
//
//	after apply -> health map, true
func (m *switchMonitor) Report() (map[string]wanstate.MemberHealth, bool) {
	return m.report()
}

// Status returns the current monitor connection and generation state.
//
// What it does:
//  1. Reads generation, connected, and event revision
//     under the monitor mutex.
//
// Example:
//
//	active monitor -> gen=3, connected=true
func (m *switchMonitor) Status() (
	generation uint64,
	connected bool,
	lost bool,
	applied bool,
	watchRev uint64,
) {
	return m.status()
}

// IsAppliedFor reports whether generation is currently applied.
//
// What it does:
//  1. Compares generation with the last applied monitor
//     generation under the mutex.
//
// Example:
//
//	matching generation -> true
func (m *switchMonitor) IsAppliedFor(generation uint64) bool {
	return m.isAppliedFor(generation)
}

type monitorTarget struct {
	bridge       string
	socket       string
	timeout      time.Duration
	pollInterval time.Duration
	reconnectMax time.Duration
	translations bool
	bfd          bool
	connectDB    func(ctx context.Context) (MonitorDB, error)
	parser       ovs.FlowParser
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
		watch.parser = target.parser
		watch.conn = conn
		watch.done = make(chan struct{})
		watch.request = request
		defer close(watch.done)
	}

	database, err := target.connectDB(setup)
	if err != nil {
		return err
	}

	if target.bfd {
		defer database.Close()
		stopBFD := database.WatchBFD(conn, target.pollInterval, request)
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
	database MonitorDB,
	conn net.Conn,
	watch *tableWatch,
) error {
	datapathID, err := database.ReadBridgeDPID(ctx, target.bridge)
	if err != nil {
		return fmt.Errorf("read bridge DPID: %w", err)
	}

	if datapathID == "" {
		slog.ErrorContext(
			ctx,
			"OVSDB did not report a datapath ID",
			"bridge",
			target.bridge,
			"err",
			errOpenFlowBridge,
		)

		return fmt.Errorf(
			"%w: OVSDB did not report a datapath ID for %q",
			errOpenFlowBridge,
			target.bridge,
		)
	}

	if err := checkOpenFlowBridge(ctx, conn, datapathID, new([256]byte)); err != nil {
		return err
	}

	if watch == nil {
		return nil
	}

	watch.bridge = datapathID

	return watch.subscribe(ctx)
}
