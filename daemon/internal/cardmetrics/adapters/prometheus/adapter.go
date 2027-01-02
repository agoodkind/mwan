// Package prometheus implements cardmetrics.SnapshotPublisher as an HTTP
// /metrics server exposing combined card, switch, conntrack, and BGP metrics.
//
// Example:
//
//	Input:  listen address "127.0.0.1:9464"
//	Output: HTTP server serving Prometheus exposition on GET /metrics
package prometheus

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/http"
	"strconv"
	"sync"
	"time"

	prom "github.com/prometheus/client_golang/prometheus"
	"github.com/prometheus/client_golang/prometheus/promhttp"

	"goodkind.io/mwan/daemon/internal/cardmetrics"
)

const (
	readHeaderTimeout     = 5 * time.Second
	millicelsiusPerDegree = 1000.0
	decimalBase           = 10
	labelBridge           = "bridge"
)

// ErrEmptyListenAddr indicates an empty Prometheus listen address.
var ErrEmptyListenAddr = errors.New("prometheus listen address is required")

// Server serves the latest cardmetrics.Snapshot over HTTP /metrics.
type Server struct {
	mu       sync.RWMutex
	latest   *cardmetrics.Snapshot
	listener net.Listener
	httpSrv  *http.Server
	registry *prom.Registry
}

// Start binds an HTTP /metrics listener on listenAddr and begins serving
// Prometheus scrapes for snapshots delivered through Publish.
//
// Example:
//
//	Input:  listenAddr "127.0.0.1:0"
//	Output: running *Server bound to an ephemeral loopback port
func Start(ctx context.Context, listenAddr string) (*Server, error) {
	if listenAddr == "" {
		return nil, ErrEmptyListenAddr
	}

	var lc net.ListenConfig
	listener, err := lc.Listen(ctx, "tcp", listenAddr)
	if err != nil {
		slog.WarnContext(ctx, "prometheus: listen failed", "addr", listenAddr, "err", err)

		return nil, fmt.Errorf("listen prometheus %s: %w", listenAddr, err)
	}

	registry := prom.NewRegistry()
	server := &Server{
		mu:       sync.RWMutex{},
		latest:   nil,
		listener: listener,
		httpSrv:  nil,
		registry: registry,
	}

	collector := &snapshotCollector{server: server}
	if err := registry.Register(collector); err != nil {
		_ = listener.Close()
		slog.WarnContext(ctx, "prometheus: register collector failed", "err", err)

		return nil, fmt.Errorf("register prometheus collector: %w", err)
	}

	mux := http.NewServeMux()
	mux.Handle("/metrics", promhttp.HandlerFor(registry, promhttp.HandlerOpts{}))

	server.httpSrv = &http.Server{
		Handler:           mux,
		ReadHeaderTimeout: readHeaderTimeout,
	}

	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("prometheus: HTTP server panicked", "err", recovered)
			}
		}()

		if serveErr := server.httpSrv.Serve(listener); serveErr != nil &&
			!errors.Is(serveErr, http.ErrServerClosed) {
			slog.Warn("prometheus: HTTP server stopped unexpectedly", "err", serveErr)
		}
	}()

	return server, nil
}

// Addr returns the bound listener address, useful when starting on port 0.
//
// Example:
//
//	Input:  Server bound on 127.0.0.1:0
//	Output: "127.0.0.1:<assigned-port>"
func (s *Server) Addr() string {
	if s == nil || s.listener == nil {
		return ""
	}

	return s.listener.Addr().String()
}

// Publish stores snap as the latest telemetry sample served on /metrics.
//
// Example:
//
//	Input:  Snapshot with sample sequence 5
//	Output: nil error; subsequent /metrics scrapes serve sequence 5
func (s *Server) Publish(_ context.Context, snap cardmetrics.Snapshot) error {
	if s == nil {
		return nil
	}

	copied := snap
	s.mu.Lock()
	s.latest = &copied
	s.mu.Unlock()

	return nil
}

// Shutdown stops the HTTP listener cleanly within ctx.
//
// Example:
//
//	Input:  5-second shutdown context
//	Output: nil error once listener closes
func (s *Server) Shutdown(ctx context.Context) error {
	if s == nil || s.httpSrv == nil {
		return nil
	}

	if err := s.httpSrv.Shutdown(ctx); err != nil {
		slog.WarnContext(ctx, "prometheus: shutdown HTTP server failed", "err", err)

		return fmt.Errorf("shutdown prometheus server: %w", err)
	}

	return nil
}

type snapshotCollector struct {
	server *Server
}

var (
	descFlowsTotal = prom.NewDesc(
		"mwan_ovs_datapath_flows_total",
		"Total active OVS datapath flows.",
		[]string{labelBridge},
		nil,
	)
	descFlowsOffloaded = prom.NewDesc(
		"mwan_ovs_datapath_flows_offloaded",
		"Fully offloaded OVS datapath flows.",
		[]string{labelBridge},
		nil,
	)
	descFlowsSoftware = prom.NewDesc(
		"mwan_ovs_datapath_flows_software",
		"Software or partially offloaded OVS datapath flows.",
		[]string{labelBridge},
		nil,
	)
	descStuckDropFlows = prom.NewDesc(
		"mwan_ovs_datapath_stuck_drop_flows",
		"OVS datapath drop flows with positive matched packet counts.",
		[]string{labelBridge},
		nil,
	)
	descSWPacketsPerSec = prom.NewDesc(
		"mwan_ovs_datapath_sw_packets_per_sec",
		"OVS software-path packets per second.",
		[]string{labelBridge},
		nil,
	)
	descChipSharePct = prom.NewDesc(
		"mwan_ovs_datapath_chip_share_percent",
		"Percentage of forwarded packets handled in hardware.",
		[]string{labelBridge},
		nil,
	)
	descLearnedTable6 = prom.NewDesc(
		"mwan_ovs_openflow_learned_table6_entries",
		"Active learned OpenFlow rules with the MWAN cookie prefix.",
		[]string{labelBridge},
		nil,
	)
	descConntrackTotal = prom.NewDesc(
		"mwan_ovs_conntrack_total",
		"Total active tracked connections.",
		[]string{labelBridge},
		nil,
	)
	descConntrackIPv4 = prom.NewDesc(
		"mwan_ovs_conntrack_ipv4",
		"Active tracked IPv4 connections.",
		[]string{labelBridge},
		nil,
	)
	descConntrackIPv6 = prom.NewDesc(
		"mwan_ovs_conntrack_ipv6",
		"Active tracked IPv6 connections.",
		[]string{labelBridge},
		nil,
	)
	descConntrackIPv6Dests = prom.NewDesc(
		"mwan_ovs_conntrack_ipv6_destinations",
		"Distinct IPv6 destinations across active tracked connections.",
		[]string{labelBridge},
		nil,
	)
	descConntrackZone = prom.NewDesc(
		"mwan_ovs_conntrack_zone_connections",
		"Active tracked connections per conntrack zone and address family.",
		[]string{labelBridge, "zone", "family"},
		nil,
	)
	descNATUniquePorts = prom.NewDesc(
		"mwan_ovs_conntrack_nat_unique_ports",
		"Unique translated NAT source ports per external address.",
		[]string{labelBridge, "address"},
		nil,
	)
	descIntervalCardDrops = prom.NewDesc(
		"mwan_card_interval_drops",
		"Combined port, chip, and DPDK packet drops during the last interval.",
		[]string{labelBridge},
		nil,
	)
	descTemperatureC = prom.NewDesc(
		"mwan_host_temperature_celsius",
		"Card temperature in degrees Celsius.",
		[]string{labelBridge},
		nil,
	)
	descBGPEstablished = prom.NewDesc(
		"mwan_bgp_peer_established",
		"BGP peer established state (1 established, 0 down).",
		[]string{labelBridge, "peer", "state"},
		nil,
	)
	descBGPRoutes = prom.NewDesc(
		"mwan_bgp_peer_advertised_routes",
		"Routes advertised to each BGP peer.",
		[]string{labelBridge, "peer", "state"},
		nil,
	)
)

// Describe registers every MWAN Prometheus metric descriptor with descsCh.
//
// Prometheus invokes Describe when registering the collector on its registry.
//
// Example:
//
//	Input:  buffered descriptor channel
//	Output: 17 mwan_* metric descriptors written to descsCh
func (*snapshotCollector) Describe(descsCh chan<- *prom.Desc) {
	descs := []*prom.Desc{
		descFlowsTotal,
		descFlowsOffloaded,
		descFlowsSoftware,
		descStuckDropFlows,
		descSWPacketsPerSec,
		descChipSharePct,
		descLearnedTable6,
		descConntrackTotal,
		descConntrackIPv4,
		descConntrackIPv6,
		descConntrackIPv6Dests,
		descConntrackZone,
		descNATUniquePorts,
		descIntervalCardDrops,
		descTemperatureC,
		descBGPEstablished,
		descBGPRoutes,
	}
	for _, desc := range descs {
		descsCh <- desc
	}
}

// Collect writes current metric samples from the latest published Snapshot.
//
// Prometheus invokes Collect during each /metrics HTTP scrape.
//
// Example:
//
//	Input:  published Snapshot with 100 offloaded flows
//	Output: mwan_ovs_datapath_flows_offloaded{bridge="br-wan"} 100
func (c *snapshotCollector) Collect(metricsCh chan<- prom.Metric) {
	c.server.mu.RLock()
	snap := c.server.latest
	c.server.mu.RUnlock()
	if snap == nil {
		return
	}

	bridge := snap.Bridge
	emitSummaryMetrics(metricsCh, bridge, snap.Summary)
	emitConntrackDetails(metricsCh, bridge, snap.Conntrack)
	emitBGPMetrics(metricsCh, bridge, snap.BGP)
}

func emitSummaryMetrics(metricsCh chan<- prom.Metric, bridge string, summary cardmetrics.Summary) {
	emitUint64 := func(desc *prom.Desc, val cardmetrics.MeasuredValue[uint64]) {
		if val.IsMeasured() {
			metricsCh <- prom.MustNewConstMetric(
				desc,
				prom.GaugeValue,
				float64(val.ValueOrZero()),
				bridge,
			)
		}
	}

	emitUint64(descFlowsTotal, summary.DPFlowsTotal)
	emitUint64(descFlowsOffloaded, summary.DPFlowsOffloaded)
	emitUint64(descFlowsSoftware, summary.DPFlowsSoftware)
	emitUint64(descSWPacketsPerSec, summary.SWPacketsPerSec)
	emitUint64(descLearnedTable6, summary.LearnedTable6Entries)
	emitUint64(descConntrackTotal, summary.ConntrackTotal)
	emitUint64(descIntervalCardDrops, summary.IntervalCardDrops)

	if summary.StuckDropFlows.IsMeasured() {
		metricsCh <- prom.MustNewConstMetric(
			descStuckDropFlows,
			prom.GaugeValue,
			float64(summary.StuckDropFlows.ValueOrZero()),
			bridge,
		)
	}

	if summary.ChipSharePercent.IsMeasured() {
		metricsCh <- prom.MustNewConstMetric(
			descChipSharePct,
			prom.GaugeValue,
			float64(summary.ChipSharePercent.ValueOrZero()),
			bridge,
		)
	}

	if summary.ConntrackIPv6Destinations.IsMeasured() {
		metricsCh <- prom.MustNewConstMetric(
			descConntrackIPv6Dests,
			prom.GaugeValue,
			float64(summary.ConntrackIPv6Destinations.ValueOrZero()),
			bridge,
		)
	}

	if summary.TemperatureMillicelsius.IsMeasured() {
		tempC := float64(summary.TemperatureMillicelsius.ValueOrZero()) / millicelsiusPerDegree
		metricsCh <- prom.MustNewConstMetric(descTemperatureC, prom.GaugeValue, tempC, bridge)
	}
}

func emitConntrackDetails(
	metricsCh chan<- prom.Metric,
	bridge string,
	conntrack *cardmetrics.ConntrackMetrics,
) {
	if conntrack == nil || conntrack.AggregateOnly {
		return
	}

	metricsCh <- prom.MustNewConstMetric(
		descConntrackIPv4,
		prom.GaugeValue,
		float64(conntrack.IPv4Count),
		bridge,
	)
	metricsCh <- prom.MustNewConstMetric(
		descConntrackIPv6,
		prom.GaugeValue,
		float64(conntrack.IPv6Count),
		bridge,
	)

	for _, zone := range conntrack.Zones {
		zoneStr := strconv.FormatUint(uint64(zone.Zone), decimalBase)
		metricsCh <- prom.MustNewConstMetric(
			descConntrackZone,
			prom.GaugeValue,
			float64(zone.IPv4Count),
			bridge,
			zoneStr,
			"ipv4",
		)
		metricsCh <- prom.MustNewConstMetric(
			descConntrackZone,
			prom.GaugeValue,
			float64(zone.IPv6Count),
			bridge,
			zoneStr,
			"ipv6",
		)
	}

	for _, pool := range conntrack.NATPortsByAddress {
		metricsCh <- prom.MustNewConstMetric(
			descNATUniquePorts,
			prom.GaugeValue,
			float64(pool.UniquePorts),
			bridge,
			pool.Address,
		)
	}
}

func emitBGPMetrics(metricsCh chan<- prom.Metric, bridge string, bgp *cardmetrics.BGPMetrics) {
	if bgp == nil {
		return
	}

	for _, peer := range bgp.Peers {
		var established float64
		if peer.Established {
			established = 1
		}

		metricsCh <- prom.MustNewConstMetric(
			descBGPEstablished,
			prom.GaugeValue,
			established,
			bridge,
			peer.Address,
			peer.SessionState,
		)
		metricsCh <- prom.MustNewConstMetric(
			descBGPRoutes,
			prom.GaugeValue,
			float64(peer.AdvertisedRoutes),
			bridge,
			peer.Address,
			peer.SessionState,
		)
	}
}
