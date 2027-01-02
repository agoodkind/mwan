package telemetry

// OTLPExporter converts each cardmetrics Snapshot into OpenTelemetry metrics
// and pushes them to an operator-configured OTLP/HTTP endpoint.
//
// Example:
//
//	Input:  Snapshot from bridge br-wan with host, conntrack, datapath, and BGP data
//	Output: OTLP/HTTP ExportMetricsServiceRequest POST delivered to the collector

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"strings"
	"sync"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/exporters/otlp/otlpmetric/otlpmetrichttp"
	"go.opentelemetry.io/otel/metric"
	sdkmetric "go.opentelemetry.io/otel/sdk/metric"
	"go.opentelemetry.io/otel/sdk/metric/metricdata"
	"go.opentelemetry.io/otel/sdk/resource"

	"goodkind.io/mwan/core/cardmetrics"
)

const (
	otlpMeterName         = "goodkind.io/mwan/daemon/cardmetrics"
	millicelsiusPerDegree = 1000.0
	bytesPerKiB           = 1024
	unitPage              = "{page}"
	unitConnection        = "{connection}"
	unitFlow              = "{flow}"
)

// ErrEmptyOTLPEndpoint indicates that OTLP export was initialized without
// an endpoint address.
var ErrEmptyOTLPEndpoint = errors.New("cardmetrics: otlp endpoint is required")

// OTLPConfig configures the OTLP/HTTP metrics exporter.
type OTLPConfig struct {
	Endpoint string
	Insecure bool
}

type otlpInstruments struct {
	cpuBusyPercent          metric.Float64ObservableGauge
	hugepagesTotal          metric.Int64ObservableGauge
	hugepagesFree           metric.Int64ObservableGauge
	hugepagesReserved       metric.Int64ObservableGauge
	hugepageSizeBytes       metric.Int64ObservableGauge
	temperatureCelsius      metric.Float64ObservableGauge
	conntrackCount          metric.Int64ObservableGauge
	conntrackIPv4Count      metric.Int64ObservableGauge
	conntrackIPv6Count      metric.Int64ObservableGauge
	conntrackLimit          metric.Int64ObservableGauge
	conntrackUtilizationPct metric.Int64ObservableGauge
	dpFlowsTotal            metric.Int64ObservableGauge
	dpFlowsOffloaded        metric.Int64ObservableGauge
	dpFlowsSoftware         metric.Int64ObservableGauge
	dpStuckDropFlows        metric.Int64ObservableGauge
	swPacketsPerSec         metric.Int64ObservableGauge
	swFallbackPercent       metric.Int64ObservableGauge
	intervalCardDrops       metric.Int64ObservableGauge
	portDrops               metric.Int64ObservableCounter
	bgpPeerEstablished      metric.Int64ObservableGauge
	bgpPeerAdvertisedRoutes metric.Int64ObservableGauge
}

type int64GaugeSpec struct {
	target *metric.Int64ObservableGauge
	name   string
	unit   string
}

type float64GaugeSpec struct {
	target *metric.Float64ObservableGauge
	name   string
	unit   string
}

// OTLPExporter translates cardmetrics Snapshots into OpenTelemetry metrics and
// pushes each sample over OTLP/HTTP.
type OTLPExporter struct {
	mu           sync.Mutex
	latest       *cardmetrics.Snapshot
	reader       *sdkmetric.ManualReader
	provider     *sdkmetric.MeterProvider
	exporter     *otlpmetrichttp.Exporter
	registration metric.Registration
}

// NewOTLPExporter initializes an OTLP/HTTP metrics exporter targeting
// cfg.Endpoint.
//
// Example:
//
//	Input:  OTLPConfig{Endpoint: "http://127.0.0.1:4318", Insecure: true}
//	Output: OTLPExporter ready to push Snapshot batches via Export
func NewOTLPExporter(ctx context.Context, cfg OTLPConfig) (*OTLPExporter, error) {
	endpoint := strings.TrimSpace(cfg.Endpoint)
	if endpoint == "" {
		return nil, ErrEmptyOTLPEndpoint
	}

	opts := buildOTLPOptions(endpoint, cfg.Insecure)
	httpExporter, err := otlpmetrichttp.New(ctx, opts...)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: create otlp exporter failed", "err", err)

		return nil, fmt.Errorf("create otlp metric exporter: %w", err)
	}

	res := resource.NewSchemaless(attribute.String("service.name", "mwan-daemon"))
	reader := sdkmetric.NewManualReader()
	provider := sdkmetric.NewMeterProvider(
		sdkmetric.WithReader(reader),
		sdkmetric.WithResource(res),
	)

	meter := provider.Meter(otlpMeterName)
	instruments, err := createOTLPInstruments(meter)
	if err != nil {
		_ = provider.Shutdown(ctx)
		_ = httpExporter.Shutdown(ctx)

		return nil, err
	}

	var out OTLPExporter
	out.reader = reader
	out.provider = provider
	out.exporter = httpExporter

	reg, err := meter.RegisterCallback(
		func(_ context.Context, observer metric.Observer) error {
			out.observeSnapshot(observer, instruments)

			return nil
		},
		instruments.all()...,
	)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: register otlp callback failed", "err", err)
		_ = provider.Shutdown(ctx)
		_ = httpExporter.Shutdown(ctx)

		return nil, fmt.Errorf("register otlp metric callback: %w", err)
	}

	out.registration = reg

	return &out, nil
}

// Export converts snap into OpenTelemetry metrics and pushes one OTLP/HTTP
// batch.
//
// Example:
//
//	Input:  context and populated Snapshot for bridge br-wan
//	Output: OTLP metrics payload POSTed to the configured collector
func (e *OTLPExporter) Export(ctx context.Context, snap cardmetrics.Snapshot) error {
	if e == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	copied := snap
	e.latest = &copied
	defer func() { e.latest = nil }()

	var resourceMetrics metricdata.ResourceMetrics
	if err := e.reader.Collect(ctx, &resourceMetrics); err != nil {
		slog.WarnContext(ctx, "cardmetrics: collect otlp metrics failed", "err", err)

		return fmt.Errorf("collect otlp metrics: %w", err)
	}

	if err := e.exporter.Export(ctx, &resourceMetrics); err != nil {
		slog.WarnContext(ctx, "cardmetrics: export otlp metrics failed", "err", err)

		return fmt.Errorf("export otlp metrics: %w", err)
	}

	return nil
}

// Publish exports snap over OTLP/HTTP for cardmetrics.SnapshotPublisher.
//
// Example:
//
//	Input:  Snapshot from bridge br-wan
//	Output: nil error when OTLP collector accepts the batch
func (e *OTLPExporter) Publish(ctx context.Context, snap cardmetrics.Snapshot) error {
	if e == nil {
		return nil
	}

	return e.Export(ctx, snap)
}

// Shutdown unregisters callbacks and closes the meter provider and HTTP
// exporter.
//
// Example:
//
//	Input:  bounded shutdown context on daemon stop
//	Output: OTLP HTTP client and provider resources released cleanly
func (e *OTLPExporter) Shutdown(ctx context.Context) error {
	if e == nil {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var errs []error
	if e.registration != nil {
		if err := e.registration.Unregister(); err != nil {
			slog.WarnContext(ctx, "cardmetrics: unregister otlp callback failed", "err", err)
			errs = append(errs, fmt.Errorf("unregister otlp callback: %w", err))
		}

		e.registration = nil
	}

	if e.provider != nil {
		if err := e.provider.Shutdown(ctx); err != nil {
			slog.WarnContext(ctx, "cardmetrics: shutdown otlp provider failed", "err", err)
			errs = append(errs, fmt.Errorf("shutdown otlp meter provider: %w", err))
		}
	}

	if e.exporter != nil {
		if err := e.exporter.Shutdown(ctx); err != nil {
			slog.WarnContext(ctx, "cardmetrics: shutdown otlp exporter failed", "err", err)
			errs = append(errs, fmt.Errorf("shutdown otlp metric exporter: %w", err))
		}
	}

	return errors.Join(errs...)
}

func buildOTLPOptions(endpoint string, insecure bool) []otlpmetrichttp.Option {
	var opts []otlpmetrichttp.Option
	if strings.Contains(endpoint, "://") {
		opts = append(opts, otlpmetrichttp.WithEndpointURL(endpoint))
	} else {
		opts = append(opts, otlpmetrichttp.WithEndpoint(endpoint))
	}

	if insecure {
		opts = append(opts, otlpmetrichttp.WithInsecure())
	}

	return opts
}

func createOTLPInstruments(meter metric.Meter) (otlpInstruments, error) {
	var inst otlpInstruments

	floatSpecs := []float64GaugeSpec{
		{target: &inst.cpuBusyPercent, name: "mwan.host.cpu.busy_percent", unit: "%"},
		{target: &inst.temperatureCelsius, name: "mwan.host.temperature_celsius", unit: "Cel"},
	}
	for _, spec := range floatSpecs {
		gauge, err := meter.Float64ObservableGauge(spec.name, metric.WithUnit(spec.unit))
		if err != nil {
			slog.Warn("cardmetrics: create float64 gauge failed", "name", spec.name, "err", err)

			return inst, fmt.Errorf("create %s gauge: %w", spec.name, err)
		}

		*spec.target = gauge
	}

	intSpecs := []int64GaugeSpec{
		{target: &inst.hugepagesTotal, name: "mwan.host.hugepages.total", unit: unitPage},
		{target: &inst.hugepagesFree, name: "mwan.host.hugepages.free", unit: unitPage},
		{target: &inst.hugepagesReserved, name: "mwan.host.hugepages.reserved", unit: unitPage},
		{target: &inst.hugepageSizeBytes, name: "mwan.host.hugepage_size_bytes", unit: "By"},
		{target: &inst.conntrackCount, name: "mwan.ovs.conntrack.count", unit: unitConnection},
		{
			target: &inst.conntrackIPv4Count,
			name:   "mwan.ovs.conntrack.ipv4_count",
			unit:   unitConnection,
		},
		{
			target: &inst.conntrackIPv6Count,
			name:   "mwan.ovs.conntrack.ipv6_count",
			unit:   unitConnection,
		},
		{target: &inst.conntrackLimit, name: "mwan.ovs.conntrack.limit", unit: unitConnection},
		{
			target: &inst.conntrackUtilizationPct,
			name:   "mwan.ovs.conntrack.utilization_percent",
			unit:   "%",
		},
		{target: &inst.dpFlowsTotal, name: "mwan.ovs.datapath.flows_total", unit: unitFlow},
		{target: &inst.dpFlowsOffloaded, name: "mwan.ovs.datapath.flows_offloaded", unit: unitFlow},
		{target: &inst.dpFlowsSoftware, name: "mwan.ovs.datapath.flows_software", unit: unitFlow},
		{
			target: &inst.dpStuckDropFlows,
			name:   "mwan.ovs.datapath.stuck_drop_flows",
			unit:   unitFlow,
		},
		{
			target: &inst.swPacketsPerSec,
			name:   "mwan.ovs.datapath.sw_packets_per_sec",
			unit:   "{packet}/s",
		},
		{
			target: &inst.swFallbackPercent,
			name:   "mwan.ovs.datapath.software_fallback_percent",
			unit:   "%",
		},
		{target: &inst.intervalCardDrops, name: "mwan.card.interval_drops", unit: "{packet}"},
		{target: &inst.bgpPeerEstablished, name: "mwan.bgp.peer.established", unit: "1"},
		{
			target: &inst.bgpPeerAdvertisedRoutes,
			name:   "mwan.bgp.peer.advertised_routes",
			unit:   "{route}",
		},
	}
	for _, spec := range intSpecs {
		gauge, err := meter.Int64ObservableGauge(spec.name, metric.WithUnit(spec.unit))
		if err != nil {
			slog.Warn("cardmetrics: create int64 gauge failed", "name", spec.name, "err", err)

			return inst, fmt.Errorf("create %s gauge: %w", spec.name, err)
		}

		*spec.target = gauge
	}

	var err error
	inst.portDrops, err = meter.Int64ObservableCounter(
		"mwan.card.port.drops",
		metric.WithUnit("{packet}"),
	)
	if err != nil {
		slog.Warn("cardmetrics: create port drops counter failed", "err", err)

		return inst, fmt.Errorf("create port drops counter: %w", err)
	}

	return inst, nil
}

func (inst otlpInstruments) all() []metric.Observable {
	return []metric.Observable{
		inst.cpuBusyPercent,
		inst.hugepagesTotal,
		inst.hugepagesFree,
		inst.hugepagesReserved,
		inst.hugepageSizeBytes,
		inst.temperatureCelsius,
		inst.conntrackCount,
		inst.conntrackIPv4Count,
		inst.conntrackIPv6Count,
		inst.conntrackLimit,
		inst.conntrackUtilizationPct,
		inst.dpFlowsTotal,
		inst.dpFlowsOffloaded,
		inst.dpFlowsSoftware,
		inst.dpStuckDropFlows,
		inst.swPacketsPerSec,
		inst.swFallbackPercent,
		inst.intervalCardDrops,
		inst.portDrops,
		inst.bgpPeerEstablished,
		inst.bgpPeerAdvertisedRoutes,
	}
}

func (e *OTLPExporter) observeSnapshot(observer metric.Observer, inst otlpInstruments) {
	snap := e.latest
	if snap == nil {
		return
	}

	var baseAttrs []attribute.KeyValue
	if snap.Bridge != "" {
		baseAttrs = append(baseAttrs, attribute.String("bridge", snap.Bridge))
	}

	observeHostMetrics(observer, inst, snap, baseAttrs)
	observeConntrackMetrics(observer, inst, snap, baseAttrs)
	observeDatapathMetrics(observer, inst, snap, baseAttrs)
	observePortMetrics(observer, inst, snap, baseAttrs)
	observeBGPMetrics(observer, inst, snap, baseAttrs)
}

func observeHostMetrics(
	observer metric.Observer,
	inst otlpInstruments,
	snap *cardmetrics.Snapshot,
	baseAttrs []attribute.KeyValue,
) {
	baseOpt := metric.WithAttributes(baseAttrs...)
	if snap.Host != nil {
		for _, core := range snap.Host.CPUCores {
			attrs := append(
				append([]attribute.KeyValue(nil), baseAttrs...),
				attribute.String("core", core.Core),
			)
			observer.ObserveFloat64(
				inst.cpuBusyPercent,
				core.BusyPercent,
				metric.WithAttributes(attrs...),
			)
		}

		observer.ObserveInt64(inst.hugepagesTotal, clampInt64(snap.Host.HugePagesTotal), baseOpt)
		observer.ObserveInt64(inst.hugepagesFree, clampInt64(snap.Host.HugePagesFree), baseOpt)
		observer.ObserveInt64(
			inst.hugepagesReserved,
			clampInt64(snap.Host.HugePagesReserved),
			baseOpt,
		)
		if snap.Host.HugePageSizeKiB > 0 {
			observer.ObserveInt64(
				inst.hugepageSizeBytes,
				clampInt64(snap.Host.HugePageSizeKiB*bytesPerKiB),
				baseOpt,
			)
		}

		if snap.Host.TemperatureMillicelsius != nil {
			attrs := append([]attribute.KeyValue(nil), baseAttrs...)
			if snap.Host.TemperatureSource != "" {
				attrs = append(attrs, attribute.String("source", snap.Host.TemperatureSource))
			}

			tempC := float64(*snap.Host.TemperatureMillicelsius) / millicelsiusPerDegree
			observer.ObserveFloat64(inst.temperatureCelsius, tempC, metric.WithAttributes(attrs...))

			return
		}
	}

	if snap.Summary.TemperatureMillicelsius.IsMeasured() {
		tempC := float64(snap.Summary.TemperatureMillicelsius.ValueOrZero()) / millicelsiusPerDegree
		observer.ObserveFloat64(inst.temperatureCelsius, tempC, baseOpt)
	}
}

func observeConntrackMetrics(
	observer metric.Observer,
	inst otlpInstruments,
	snap *cardmetrics.Snapshot,
	baseAttrs []attribute.KeyValue,
) {
	baseOpt := metric.WithAttributes(baseAttrs...)
	if snap.Conntrack != nil {
		observer.ObserveInt64(inst.conntrackCount, clampInt64(snap.Conntrack.Total), baseOpt)
		if !snap.Conntrack.AggregateOnly {
			observer.ObserveInt64(
				inst.conntrackIPv4Count,
				clampInt64(snap.Conntrack.IPv4Count),
				baseOpt,
			)
			observer.ObserveInt64(
				inst.conntrackIPv6Count,
				clampInt64(snap.Conntrack.IPv6Count),
				baseOpt,
			)
		}

		if snap.Conntrack.ConfiguredLimit != nil {
			observer.ObserveInt64(
				inst.conntrackLimit,
				int64(*snap.Conntrack.ConfiguredLimit),
				baseOpt,
			)
		}
	} else if snap.Summary.ConntrackTotal.IsMeasured() {
		observer.ObserveInt64(
			inst.conntrackCount,
			clampInt64(snap.Summary.ConntrackTotal.ValueOrZero()),
			baseOpt,
		)
	}

	if snap.Summary.ConntrackUtilizationPct.IsMeasured() {
		observer.ObserveInt64(
			inst.conntrackUtilizationPct,
			int64(snap.Summary.ConntrackUtilizationPct.ValueOrZero()),
			baseOpt,
		)
	}
}

func observeDatapathMetrics(
	observer metric.Observer,
	inst otlpInstruments,
	snap *cardmetrics.Snapshot,
	baseAttrs []attribute.KeyValue,
) {
	baseOpt := metric.WithAttributes(baseAttrs...)
	if snap.Summary.DPFlowsTotal.IsMeasured() {
		observer.ObserveInt64(
			inst.dpFlowsTotal,
			clampInt64(snap.Summary.DPFlowsTotal.ValueOrZero()),
			baseOpt,
		)
	}

	if snap.Summary.DPFlowsOffloaded.IsMeasured() {
		observer.ObserveInt64(
			inst.dpFlowsOffloaded,
			clampInt64(snap.Summary.DPFlowsOffloaded.ValueOrZero()),
			baseOpt,
		)
	}

	if snap.Summary.DPFlowsSoftware.IsMeasured() {
		observer.ObserveInt64(
			inst.dpFlowsSoftware,
			clampInt64(snap.Summary.DPFlowsSoftware.ValueOrZero()),
			baseOpt,
		)
	}

	if snap.Summary.StuckDropFlows.IsMeasured() {
		observer.ObserveInt64(
			inst.dpStuckDropFlows,
			int64(snap.Summary.StuckDropFlows.ValueOrZero()),
			baseOpt,
		)
	}

	if snap.Summary.SWPacketsPerSec.IsMeasured() {
		observer.ObserveInt64(
			inst.swPacketsPerSec,
			clampInt64(snap.Summary.SWPacketsPerSec.ValueOrZero()),
			baseOpt,
		)
	}

	if snap.Summary.SoftwareFallbackPercentVal.IsMeasured() {
		observer.ObserveInt64(
			inst.swFallbackPercent,
			int64(snap.Summary.SoftwareFallbackPercentVal.ValueOrZero()),
			baseOpt,
		)
	}
}

func observePortMetrics(
	observer metric.Observer,
	inst otlpInstruments,
	snap *cardmetrics.Snapshot,
	baseAttrs []attribute.KeyValue,
) {
	baseOpt := metric.WithAttributes(baseAttrs...)
	if snap.Summary.IntervalCardDrops.IsMeasured() {
		observer.ObserveInt64(
			inst.intervalCardDrops,
			clampInt64(snap.Summary.IntervalCardDrops.ValueOrZero()),
			baseOpt,
		)
	}

	for _, port := range snap.Ports {
		portAttrs := append(
			append([]attribute.KeyValue(nil), baseAttrs...),
			attribute.String("port", port.Name),
			attribute.String("kind", port.Kind),
		)

		dropCounters := []struct {
			reason string
			value  uint64
		}{
			{reason: "rx_discards_phy", value: port.RXDiscardsPhy},
			{reason: "tx_discards_phy", value: port.TXDiscardsPhy},
			{reason: "rx_out_of_buffer", value: port.RXOutOfBuffer},
			{reason: "rx_steer_missed_packets", value: port.RXSteerMissedPackets},
			{reason: "tx_queue_drops", value: port.TXQueueDrops},
			{reason: "oversize_drops", value: port.OversizeDrops},
		}
		for _, counter := range dropCounters {
			attrs := append(
				append([]attribute.KeyValue(nil), portAttrs...),
				attribute.String("reason", counter.reason),
			)
			observer.ObserveInt64(
				inst.portDrops,
				clampInt64(counter.value),
				metric.WithAttributes(attrs...),
			)
		}
	}
}

func observeBGPMetrics(
	observer metric.Observer,
	inst otlpInstruments,
	snap *cardmetrics.Snapshot,
	baseAttrs []attribute.KeyValue,
) {
	if snap.BGP == nil {
		return
	}

	for _, peer := range snap.BGP.Peers {
		peerAttrs := append(
			append([]attribute.KeyValue(nil), baseAttrs...),
			attribute.String("peer", peer.Address),
			attribute.String("state", peer.SessionState),
		)
		opt := metric.WithAttributes(peerAttrs...)

		var established int64
		if peer.Established {
			established = 1
		}

		observer.ObserveInt64(inst.bgpPeerEstablished, established, opt)
		observer.ObserveInt64(inst.bgpPeerAdvertisedRoutes, int64(peer.AdvertisedRoutes), opt)
	}
}

func clampInt64(value uint64) int64 {
	if value > math.MaxInt64 {
		return math.MaxInt64
	}

	return int64(value)
}
