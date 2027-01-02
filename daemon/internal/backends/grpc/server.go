package grpc

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"time"

	coreapi "goodkind.io/mwan/core/api"
	"goodkind.io/mwan/core/cardmetrics"
	"goodkind.io/mwan/core/forwarding"
	"goodkind.io/mwan/core/wanstate"
	mwanv1 "goodkind.io/mwan/proto/mwan/v1"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Server adapts core/api.Service to the generated MwanDaemonServer gRPC
// interface.
type Server struct {
	mwanv1.UnimplementedMwanDaemonServer

	service *coreapi.Service
	log     *slog.Logger
}

// NewServer wraps service in a gRPC Server adapter.
//
// The daemon passes the returned Server to Serve so protobuf RPC requests
// delegate directly to core/api without embedding gRPC types in core packages.
//
// Example:
//
//	Passing a nil logger falls back to slog.Default and returns a Server
//	ready to register with mwanv1.RegisterMwanDaemonServer.
func NewServer(log *slog.Logger, service *coreapi.Service) *Server {
	if log == nil {
		log = slog.Default()
	}

	return &Server{
		UnimplementedMwanDaemonServer: mwanv1.UnimplementedMwanDaemonServer{},
		service:                       service,
		log:                           log,
	}
}

// GetHealth handles the GetHealth RPC by delegating to core/api.Service.
//
// It returns per-interface reachability, failed units, and BGP health flags.
//
// Example:
//
//	A healthy gateway reports IPv4OK true and an empty FailedUnits slice.
func (s *Server) GetHealth(
	ctx context.Context,
	_ *mwanv1.GetHealthRequest,
) (*mwanv1.GetHealthResponse, error) {
	ctx = enrichRPCContext(ctx)
	report := s.service.GetHealth(ctx)

	return toHealthProto(report), nil
}

// Ping handles the Ping RPC by delegating to core/api.Service.
//
// It executes a bounded echo probe and reports received reply count.
//
// Example:
//
//	A reachable target returns Success true with PacketsReceived greater
//	than zero.
func (s *Server) Ping(
	ctx context.Context,
	req *mwanv1.PingRequest,
) (*mwanv1.PingResponse, error) {
	ctx = enrichRPCContext(ctx)
	res, err := s.service.Ping(
		ctx,
		coreapi.PingRequest{
			Target:        req.GetTarget(),
			Count:         req.GetCount(),
			Timeout:       time.Duration(req.GetTimeoutSeconds()) * time.Second,
			BindInterface: req.GetBindInterface(),
		},
	)
	if err != nil {
		return nil, mapAPIError(err)
	}

	return &mwanv1.PingResponse{
		Success:         res.Success,
		PacketsReceived: res.PacketsReceived,
	}, nil
}

// GetConfigState handles the GetConfigState RPC via core/api.Service.
//
// It returns config hashes, the sha256sum manifest, and loaded network hash.
//
// Example:
//
//	A loaded daemon returns non-empty ConfigHash and LoadedNetworkHash.
func (s *Server) GetConfigState(
	ctx context.Context,
	_ *mwanv1.GetConfigStateRequest,
) (*mwanv1.GetConfigStateResponse, error) {
	ctx = enrichRPCContext(ctx)
	state := s.service.GetConfigState(ctx)

	return &mwanv1.GetConfigStateResponse{
		ConfigHash:        state.ConfigHash,
		ConfigManifest:    state.ConfigManifest,
		LastChangeEpoch:   state.LastChangeEpoch,
		LoadedNetworkHash: state.LoadedNetworkHash,
	}, nil
}

// GetSystemInfo handles the GetSystemInfo RPC via core/api.Service.
//
// It maps host resource metrics and installed component versions from
// core/api.SystemInfo into the protobuf response message.
//
// Example:
//
//	A healthy host returns hostname, uptime, memory totals, and versions
//	for each installed daemon component.
func (s *Server) GetSystemInfo(
	ctx context.Context,
	_ *mwanv1.GetSystemInfoRequest,
) (*mwanv1.GetSystemInfoResponse, error) {
	ctx = enrichRPCContext(ctx)
	info, err := s.service.GetSystemInfo(ctx)
	if err != nil {
		return nil, mapAPIError(err)
	}

	components := make([]*mwanv1.ComponentVersion, 0, len(info.Components))
	for _, comp := range info.Components {
		components = append(
			components,
			&mwanv1.ComponentVersion{
				Name:        comp.Name,
				Description: comp.Description,
				Version:     comp.Version,
			},
		)
	}

	return &mwanv1.GetSystemInfoResponse{
		Hostname:         info.Hostname,
		UptimeSeconds:    info.UptimeSeconds,
		LoadAverage:      info.LoadAverage,
		MemoryUsedBytes:  info.MemoryUsedBytes,
		MemoryTotalBytes: info.MemoryTotalBytes,
		DiskUsedBytes:    info.DiskUsedBytes,
		DiskTotalBytes:   info.DiskTotalBytes,
		Components:       components,
	}, nil
}

// GetBGPStatus handles the GetBGPStatus RPC via core/api.Service.
//
// It converts internal BGP announcement flags and peer states into the
// protobuf response returned to CLI clients.
//
// Example:
//
//	When all peers are established, GetBGPStatus sets AllEstablished to
//	true and lists each peer session.
func (s *Server) GetBGPStatus(
	ctx context.Context,
	_ *mwanv1.GetBGPStatusRequest,
) (*mwanv1.GetBGPStatusResponse, error) {
	ctx = enrichRPCContext(ctx)
	report, err := s.service.GetBGPStatus(ctx)
	if err != nil {
		return nil, mapAPIError(err)
	}

	return toBGPStatusProto(report), nil
}

// AnnounceRoutes handles the AnnounceRoutes RPC via core/api.Service.
//
// It asks the active BGP speaker to originate default routes.
//
// Example:
//
//	When forwarding is up, AnnounceRoutes returns Success true and no error.
func (s *Server) AnnounceRoutes(
	ctx context.Context,
	_ *mwanv1.AnnounceRoutesRequest,
) (*mwanv1.AnnounceRoutesResponse, error) {
	ctx = enrichRPCContext(ctx)
	res, err := s.service.AnnounceRoutes(ctx)
	if err != nil {
		return nil, mapAPIError(err)
	}

	return &mwanv1.AnnounceRoutesResponse{
		Success: res.Success,
		Error:   res.Error,
	}, nil
}

// WithdrawRoutes handles the WithdrawRoutes RPC via core/api.Service.
//
// It asks the active BGP speaker to withdraw originated default routes.
//
// Example:
//
//	Calling WithdrawRoutes returns Success true after withdrawal completes.
func (s *Server) WithdrawRoutes(
	ctx context.Context,
	_ *mwanv1.WithdrawRoutesRequest,
) (*mwanv1.WithdrawRoutesResponse, error) {
	ctx = enrichRPCContext(ctx)
	res, err := s.service.WithdrawRoutes(ctx)
	if err != nil {
		return nil, mapAPIError(err)
	}

	return &mwanv1.WithdrawRoutesResponse{
		Success: res.Success,
		Error:   res.Error,
	}, nil
}

// GetForwardingStatus handles the GetForwardingStatus RPC via core/api.
//
// It returns per-family forwarding readiness from core/api.Service.
//
// Example:
//
//	A healthy gateway reports FORWARDING_STATE_UP for IPv4 and IPv6.
func (s *Server) GetForwardingStatus(
	ctx context.Context,
	_ *mwanv1.GetForwardingStatusRequest,
) (*mwanv1.GetForwardingStatusResponse, error) {
	ctx = enrichRPCContext(ctx)
	st := s.service.GetForwardingStatus(ctx)

	return &mwanv1.GetForwardingStatusResponse{
		Ipv4: mapForwardingState(st.IPv4),
		Ipv6: mapForwardingState(st.IPv6),
	}, nil
}

// GetStatus handles the GetStatus RPC by delegating to core/api.Service.
//
// It aggregates role, dataplane, forwarding, health, providers, and BGP state.
//
// Example:
//
//	GetStatus returns one ProviderStatus entry for each configured provider.
func (s *Server) GetStatus(
	ctx context.Context,
	_ *mwanv1.GetStatusRequest,
) (*mwanv1.GetStatusResponse, error) {
	ctx = enrichRPCContext(ctx)
	report := s.service.GetStatus(ctx)

	providers := make([]*mwanv1.ProviderStatus, 0, len(report.Providers))
	for _, provider := range report.Providers {
		providers = append(
			providers,
			&mwanv1.ProviderStatus{
				Name:            provider.Name,
				InterfaceName:   provider.InterfaceName,
				LinkUp:          provider.LinkUp,
				Ipv4Healthy:     provider.IPv4Healthy,
				Ipv6Healthy:     provider.IPv6Healthy,
				Ipv4Eligible:    provider.IPv4Eligible,
				Ipv6Eligible:    provider.IPv6Eligible,
				DelegatedPrefix: provider.DelegatedPrefix,
				Tier:            provider.Tier,
				Weight:          provider.Weight,
			},
		)
	}

	resp := &mwanv1.GetStatusResponse{
		Role:      report.Role,
		Dataplane: report.Dataplane,
		Forwarding: &mwanv1.GetForwardingStatusResponse{
			Ipv4: mapForwardingState(report.Forwarding.IPv4),
			Ipv6: mapForwardingState(report.Forwarding.IPv6),
		},
		Health:    toHealthProto(report.Health),
		Providers: providers,
		Bgp:       nil,
	}
	if report.BGP != nil {
		resp.Bgp = toBGPStatusProto(*report.BGP)
	}

	return resp, nil
}

// GetOVSRules handles the GetOVSRules RPC by delegating to core/api.Service.
//
// It reports installed OpenFlow rules when the active dataplane supports rule
// inspection.
//
// Example:
//
//	A non-OVS dataplane returns Configured false with no rules.
func (s *Server) GetOVSRules(
	ctx context.Context,
	_ *mwanv1.GetOVSRulesRequest,
) (*mwanv1.GetOVSRulesResponse, error) {
	ctx = enrichRPCContext(ctx)
	report, err := s.service.GetOVSRules(ctx)
	if err != nil {
		return nil, mapAPIError(err)
	}

	if !report.Configured {
		return &mwanv1.GetOVSRulesResponse{
			Configured: false,
			Bridge:     "",
			Rules:      nil,
		}, nil
	}

	protoRules := make([]*mwanv1.OVSRule, 0, len(report.Rules))
	for _, rule := range report.Rules {
		entry := &mwanv1.OVSRule{
			Name:             rule.Name,
			Definition:       rule.Definition,
			Forwarding:       rule.Forwarding,
			Packets:          nil,
			OffloadedPackets: nil,
		}
		if rule.Packets != nil {
			packets := *rule.Packets
			entry.Packets = &packets
		}

		if rule.Offloaded != nil {
			offloaded := *rule.Offloaded
			entry.OffloadedPackets = &offloaded
		}

		protoRules = append(protoRules, entry)
	}

	return &mwanv1.GetOVSRulesResponse{
		Configured: true,
		Bridge:     report.Bridge,
		Rules:      protoRules,
	}, nil
}

// GetCardMetrics handles the GetCardMetrics RPC via core/api.Service.
//
// It converts the latest card telemetry snapshot and summary into protobuf.
//
// Example:
//
//	When card metrics are disabled, Configured is false and Summary is nil.
func (s *Server) GetCardMetrics(
	ctx context.Context,
	_ *mwanv1.GetCardMetricsRequest,
) (*mwanv1.GetCardMetricsResponse, error) {
	ctx = enrichRPCContext(ctx)
	report, err := s.service.GetCardMetrics(ctx)
	if err != nil {
		return nil, mapAPIError(err)
	}

	if !report.Configured {
		return &mwanv1.GetCardMetricsResponse{
			Configured:       false,
			Available:        false,
			Bridge:           "",
			IntervalMillis:   0,
			CollectedAtEpoch: 0,
			SampleSequence:   0,
			Summary:          nil,
			ActiveAlerts:     nil,
			SnapshotJson:     "",
		}, nil
	}

	if !report.Available || report.Snapshot == nil {
		return &mwanv1.GetCardMetricsResponse{
			Configured:       true,
			Available:        false,
			Bridge:           "",
			IntervalMillis:   0,
			CollectedAtEpoch: 0,
			SampleSequence:   0,
			Summary:          nil,
			ActiveAlerts:     nil,
			SnapshotJson:     "",
		}, nil
	}

	snap := report.Snapshot
	var collectedAt int64
	if !snap.CollectedAt.IsZero() {
		collectedAt = snap.CollectedAt.Unix()
	}

	return &mwanv1.GetCardMetricsResponse{
		Configured:       true,
		Available:        true,
		Bridge:           snap.Bridge,
		IntervalMillis:   snap.IntervalMillis,
		CollectedAtEpoch: collectedAt,
		SampleSequence:   snap.SampleSequence,
		Summary:          toCardMetricsSummaryProto(snap.Summary),
		ActiveAlerts:     append([]string(nil), snap.ActiveAlerts...),
		SnapshotJson:     report.SnapshotJSON,
	}, nil
}

// WatchEvents streams daemon wanstate events until the client disconnects.
//
// It subscribes to live health transitions and config changes from core/api.
//
// Example:
//
//	Canceling the stream context ends WatchEvents cleanly.
func (s *Server) WatchEvents(
	_ *mwanv1.WatchEventsRequest,
	stream mwanv1.MwanDaemon_WatchEventsServer,
) error {
	ctx := enrichRPCContext(stream.Context())
	events, unsubscribe := s.service.WatchEvents()
	defer unsubscribe()

	if events == nil {
		<-ctx.Done()
		if err := ctx.Err(); err != nil {
			s.log.WarnContext(ctx, "watch events stream ended", "err", err)

			return fmt.Errorf("watch events stream: %w", err)
		}

		return nil
	}

	for {
		select {
		case <-ctx.Done():
			if err := ctx.Err(); err != nil {
				s.log.WarnContext(ctx, "watch events stream ended", "err", err)

				return fmt.Errorf("watch events stream: %w", err)
			}

			return nil
		case ev, ok := <-events:
			if !ok {
				return nil
			}

			protoEvent := daemonEventFromWanstate(ev)
			if protoEvent == nil {
				continue
			}

			if err := stream.Send(protoEvent); err != nil {
				s.log.WarnContext(ctx, "watch events stream send failed", "err", err)

				return fmt.Errorf("send watch event: %w", err)
			}
		}
	}
}

func mapAPIError(err error) error {
	if errors.Is(err, coreapi.ErrInvalidArgument) {
		return status.Error(codes.InvalidArgument, err.Error())
	}

	if errors.Is(err, coreapi.ErrUnavailable) {
		return status.Error(codes.Unavailable, err.Error())
	}

	return status.Error(codes.Internal, err.Error())
}

func toHealthProto(report coreapi.HealthReport) *mwanv1.GetHealthResponse {
	ifaces := make([]*mwanv1.WANStatus, 0, len(report.WANInterfaces))
	for _, iface := range report.WANInterfaces {
		ifaces = append(
			ifaces,
			&mwanv1.WANStatus{
				Name:          iface.Name,
				LinkUp:        iface.LinkUp,
				Ipv4Reachable: iface.IPv4Reachable,
				Ipv6Reachable: iface.IPv6Reachable,
			},
		)
	}

	return &mwanv1.GetHealthResponse{
		Ipv4Ok:            report.IPv4OK,
		Ipv6Ok:            report.IPv6OK,
		WanInterfaces:     ifaces,
		FailedUnits:       report.FailedUnits,
		BgpAnnouncing:     report.BGPAnnouncing,
		BgpAllEstablished: report.BGPAllEstablished,
	}
}

func toBGPStatusProto(report coreapi.BGPStatusReport) *mwanv1.GetBGPStatusResponse {
	peers := make([]*mwanv1.BGPPeerStatus, 0, len(report.Peers))
	for _, peerStatus := range report.Peers {
		peers = append(
			peers,
			&mwanv1.BGPPeerStatus{
				Address:      peerStatus.Address,
				Afi:          peerStatus.AFI,
				SessionState: peerStatus.State,
				Established:  peerStatus.Established,
				UpSinceEpoch: peerStatus.UpSince,
			},
		)
	}

	return &mwanv1.GetBGPStatusResponse{
		Announcing:     report.Announcing,
		AnnouncingIpv4: report.AnnouncingIPv4,
		AnnouncingIpv6: report.AnnouncingIPv6,
		AllEstablished: report.AllEstablished,
		Peers:          peers,
	}
}

func toCardMetricsSummaryProto(summary cardmetrics.Summary) *mwanv1.CardMetricsSummary {
	out := &mwanv1.CardMetricsSummary{
		ChipInternalOobTotal:      summary.ChipInternalOOBTotal.ValueOrZero(),
		ChipInternalOobPerSec:     summary.ChipInternalOOBPerSec.ValueOrZero(),
		HairpinOobTotal:           summary.HairpinOOBTotal.ValueOrZero(),
		DpFlowsTotal:              summary.DPFlowsTotal.ValueOrZero(),
		DpFlowsOffloaded:          summary.DPFlowsOffloaded.ValueOrZero(),
		DpFlowsSoftware:           summary.DPFlowsSoftware.ValueOrZero(),
		SwPacketsPerSec:           summary.SWPacketsPerSec.ValueOrZero(),
		ChipSharePercent:          uint32(summary.ChipSharePercent.ValueOrZero()),
		StuckDropFlows:            summary.StuckDropFlows.ValueOrZero(),
		ConntrackTotal:            summary.ConntrackTotal.ValueOrZero(),
		ConntrackIpv6Destinations: summary.ConntrackIPv6Destinations.ValueOrZero(),
		LearnedTable6Entries:      summary.LearnedTable6Entries.ValueOrZero(),
		RevFlowTablePerSec:        summary.RevFlowTablePerSec.ValueOrZero(),
		Table0RefreshesPerMin:     summary.Table0RefreshesPerMin.ValueOrZero(),
		OvsPid:                    summary.OVSPID.ValueOrZero(),
		OvsRestarts:               summary.OVSRestarts.ValueOrZero(),
		OvsUptimeSeconds:          summary.OVSUptimeSeconds.ValueOrZero(),
		TemperatureMillicelsius:   nil,
	}
	if summary.TemperatureMillicelsius.IsMeasured() {
		temp := summary.TemperatureMillicelsius.ValueOrZero()
		out.TemperatureMillicelsius = &temp
	}

	return out
}

func mapForwardingState(st forwarding.Status) mwanv1.ForwardingState {
	switch st {
	case forwarding.StatusUp:
		return mwanv1.ForwardingState_FORWARDING_STATE_UP
	case forwarding.StatusDown:
		return mwanv1.ForwardingState_FORWARDING_STATE_DOWN
	case forwarding.StatusUnknown:
		return mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN
	default:
		return mwanv1.ForwardingState_FORWARDING_STATE_UNKNOWN
	}
}

func daemonEventFromWanstate(event wanstate.Event) *mwanv1.DaemonEvent {
	switch event.Kind {
	case wanstate.EventHealthTransition:
		if event.HealthTransition == nil {
			return nil
		}

		return &mwanv1.DaemonEvent{
			TimestampEpoch: event.Timestamp.Unix(),
			Event: &mwanv1.DaemonEvent_HealthTransition{
				HealthTransition: &mwanv1.HealthTransitionEvent{
					InterfaceName: event.HealthTransition.Iface,
					OldState:      string(event.HealthTransition.Previous),
					NewState:      string(event.HealthTransition.Current),
				},
			},
		}
	case wanstate.EventConfigChanged:
		if event.ConfigChange == nil {
			return nil
		}

		return &mwanv1.DaemonEvent{
			TimestampEpoch: event.Timestamp.Unix(),
			Event: &mwanv1.DaemonEvent_ConfigChanged{
				ConfigChanged: &mwanv1.ConfigChangedEvent{
					OldHash: event.ConfigChange.OldHash,
					NewHash: event.ConfigChange.NewHash,
				},
			},
		}
	default:
		return nil
	}
}
