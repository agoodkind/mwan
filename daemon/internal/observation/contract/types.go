// Package contract defines observation types shared across runtime packages.
package contract

import (
	"encoding/json"
	"fmt"
	"log/slog"
	"net/netip"
	"time"

	"github.com/cloudflare/cloudflare-go/v7/load_balancers"
)

// CloneResult copies nested pool metadata and distribution evidence via JSON
// round-trip so callers cannot mutate shared slices or pointers.
//
// wanstate.Store and continuous observation runners call CloneResult before
// storing or delivering a Result across goroutines.
//
// Example:
//
//	Copying a Cloudflare pool health result isolates its nested origin
//	slices before storing the snapshot in wanstate.Store.
func CloneResult(result Result) (Result, error) {
	data, err := json.Marshal(result)
	if err != nil {
		slog.Warn("observation result could not be encoded", "check_id", result.CheckID, "err", err)

		return Result{}, fmt.Errorf("encode observation copy: %w", err)
	}

	var copied Result
	if err := json.Unmarshal(data, &copied); err != nil {
		slog.Warn("observation result could not be copied", "check_id", result.CheckID, "err", err)

		return copied, fmt.Errorf("decode observation copy: %w", err)
	}

	return copied, nil
}

// CloneCheck copies nested check requirements before consumers modify them.
//
// Runners and policy builders call CloneCheck before sharing a CheckSpec
// across goroutines or storing snapshots. It round-trips JSON to isolate
// nested slices and maps.
//
// Example:
//
//	Cloning an HTTP health check specification isolates expected status
//	codes before a worker goroutine begins polling the target endpoint.
func CloneCheck(check CheckSpec) (CheckSpec, error) {
	data, err := json.Marshal(check)
	if err != nil {
		slog.Warn("observation check could not be encoded", "check_id", check.ID, "err", err)

		return CheckSpec{}, fmt.Errorf("encode check copy: %w", err)
	}

	var copied CheckSpec
	if err := json.Unmarshal(data, &copied); err != nil {
		slog.Warn("observation check could not be copied", "check_id", check.ID, "err", err)

		return copied, fmt.Errorf("decode check copy: %w", err)
	}

	return copied, nil
}

// FreshResult updates verdict availability without altering observations.
//
// It compares now against result.ObservedAt and check.MaxAgeSeconds,
// marking missing or expired records as unavailable with OutcomeUnknown.
//
// Example:
//
//	Evaluating a 90-second-old result against a 60-second max age returns
//	AvailabilityStale while preserving the original ObservedAt timestamp.
func FreshResult(check CheckSpec, result Result, now time.Time) Result {
	age := now.Sub(result.ObservedAt)
	if result.ObservedAt.IsZero() {
		result.Availability = AvailabilityMissing
		result.Outcome = OutcomeUnknown
		result.Reason = "observation has no timestamp"
	} else if age < 0 || check.MaxAgeSeconds <= 0 || age > time.Duration(
		check.MaxAgeSeconds,
	)*time.Second {
		result.Availability = AvailabilityStale
		result.Outcome = OutcomeUnknown
		result.Reason = "observation freshness expired"
	}

	return result
}

// Operation selects the production probe or provider observation.
type Operation string

const (
	// OperationHTTP requires configured HTTP status and body semantics.
	OperationHTTP Operation = "http"
	// OperationDNS requires addresses from the configured resolver.
	OperationDNS Operation = "dns"
	// OperationPing requires an ICMP echo reply.
	OperationPing Operation = "ping"
	// OperationPublicIP records the externally reported source address.
	OperationPublicIP Operation = "public_ip"
	// OperationDistribution requires independent provider distribution
	// observations.
	OperationDistribution Operation = "distribution"
	// OperationCloudflarePool reads provider pool health.
	OperationCloudflarePool Operation = "cloudflare_pool"
	// OperationSSHBanner checks the advertised SSH server version.
	OperationSSHBanner Operation = "ssh_banner"
)

// Dimension identifies the independent health requirement being observed.
type Dimension string

const (
	// DimensionDownstreamApplication checks a downstream client application reply.
	DimensionDownstreamApplication Dimension = "downstream_application"
	// DimensionInboundApplication checks an inbound application reply.
	DimensionInboundApplication Dimension = "inbound_application"
	// DimensionConnectionDistribution checks provider selection across
	// new requests.
	DimensionConnectionDistribution Dimension = "connection_distribution"
	// DimensionInboundPool checks an external load balancer pool.
	DimensionInboundPool Dimension = "inbound_pool"
	// DimensionProviderEgress checks a configured provider path.
	DimensionProviderEgress Dimension = "provider_egress"
	// DimensionPingPath checks an ICMP source and selected kernel route.
	DimensionPingPath Dimension = "ping_path"
	// DimensionPublicIP checks the externally reported address.
	DimensionPublicIP Dimension = "public_ip"
)

// Family restricts both the request and its acceptance to one IP version.
type Family string

const (
	// FamilyIPv4 requires IPv4 execution and results.
	FamilyIPv4 Family = "ipv4"
	// FamilyIPv6 requires IPv6 execution and results.
	FamilyIPv6 Family = "ipv6"
)

// Router classifies an observed next hop using current path metadata.
type Router string

const (
	// RouterPrimary identifies the configured primary next hop.
	RouterPrimary Router = "primary"
	// RouterBackup identifies the configured backup next hop.
	RouterBackup Router = "backup"
)

// PublicIPPolicy selects external family checking or current assignment
// checking.
type PublicIPPolicy string

const (
	// PublicIPFamilyOnly accepts the reported family without attribution.
	PublicIPFamilyOnly PublicIPPolicy = "family_only"
	// PublicIPCurrentAssignment requires a current valid provider assignment.
	PublicIPCurrentAssignment PublicIPPolicy = "current_assignment"
)

// EndpointKind identifies where a probe runs.
type EndpointKind string

const (
	// EndpointLocal runs the probe on the gateway.
	EndpointLocal EndpointKind = "local"
)

// Endpoint identifies the local probe machine.
type Endpoint struct {
	Kind      EndpointKind `json:"kind"`
	MachineID string       `json:"machine_id"`
}

// CheckSpec defines a positive reply and the required observer and path.
type CheckSpec struct {
	ID                        string            `json:"id"`
	Dimension                 Dimension         `json:"dimension"`
	Operation                 Operation         `json:"operation"`
	Observer                  Endpoint          `json:"observer"`
	Family                    Family            `json:"family"`
	ConnectionID              string            `json:"connection_id,omitempty"`
	Router                    Router            `json:"router,omitempty"`
	Interface                 string            `json:"interface,omitempty"`
	Source                    netip.Addr        `json:"source,omitzero"`
	Target                    string            `json:"target"`
	TimeoutSeconds            int               `json:"timeout_seconds"`
	MaxAgeSeconds             int               `json:"max_age_seconds"`
	HTTPMethod                string            `json:"http_method,omitempty"`
	ExpectedHTTPStatus        []int             `json:"expected_http_status,omitempty"`
	ExpectedBody              string            `json:"expected_body,omitempty"`
	ExpectedNextHop           netip.Addr        `json:"expected_next_hop,omitzero"`
	DNSExpectedAddresses      []netip.Addr      `json:"dns_expected_addresses,omitempty"`
	DNSServer                 string            `json:"dns_server,omitempty"`
	ExpectedSSHVersion        string            `json:"expected_ssh_version,omitempty"`
	CloudflarePoolID          string            `json:"cloudflare_pool_id,omitempty"`
	CloudflareExpectedOrigins []string          `json:"cloudflare_expected_origins,omitempty"`
	DistributionSamples       int               `json:"distribution_samples,omitempty"`
	DistributionPlan          *DistributionPlan `json:"distribution_plan,omitempty"`
	PublicIPPolicy            PublicIPPolicy    `json:"public_ip_policy,omitempty"`
}

// Availability separates a performed observation from missing or unusable
// evidence.
type Availability string

const (
	// AvailabilityComplete indicates that the target probe produced a verdict.
	AvailabilityComplete Availability = "complete"
	// AvailabilityMissing indicates that required evidence is unavailable.
	AvailabilityMissing Availability = "missing"
	// AvailabilityStale indicates that an observation has expired.
	AvailabilityStale Availability = "stale"
	// AvailabilityError indicates an observer or execution failure.
	AvailabilityError Availability = "error"
)

// Outcome distinguishes a healthy reply from failure or an unknown verdict.
type Outcome string

const (
	// OutcomePass indicates the required response and path were observed.
	OutcomePass Outcome = "pass"
	// OutcomeFail indicates an observed target or response failure.
	OutcomeFail Outcome = "fail"
	// OutcomeUnknown indicates that available evidence cannot determine health.
	OutcomeUnknown Outcome = "unknown"
)

// Path records socket addresses and the subsequently queried kernel route.
type Path struct {
	Source          netip.Addr `json:"source,omitzero"`
	Destination     netip.Addr `json:"destination,omitzero"`
	SourcePort      uint16     `json:"source_port,omitempty"`
	DestinationPort uint16     `json:"destination_port,omitempty"`
	NextHop         netip.Addr `json:"next_hop,omitzero"`
	Interface       string     `json:"interface,omitempty"`
	ConnectionID    string     `json:"connection_id,omitempty"`
	Router          Router     `json:"router,omitempty"`
}

// DistributionSample records one request and its measured provider association.
type DistributionSample struct {
	StartedAt    time.Time    `json:"started_at"`
	At           time.Time    `json:"at"`
	CheckID      string       `json:"check_id"`
	Observer     Endpoint     `json:"observer"`
	Path         Path         `json:"path"`
	Ingress      TCPIngress   `json:"ingress"`
	Transit      TCPIngress   `json:"transit"`
	Availability Availability `json:"availability"`
	Outcome      Outcome      `json:"outcome"`
	Reason       string       `json:"reason,omitempty"`
	PublicIP     netip.Addr   `json:"public_ip"`
	ConnectionID string       `json:"connection_id"`
	HTTPStatus   int          `json:"http_status"`
	ResponseBody string       `json:"response_body,omitempty"`
}

// Result stores one observation with endpoint, family, and reply evidence.
type Result struct {
	CheckID               string               `json:"check_id"`
	Dimension             Dimension            `json:"dimension"`
	Operation             Operation            `json:"operation"`
	Target                string               `json:"target"`
	PublicIPPolicy        PublicIPPolicy       `json:"public_ip_policy,omitempty"`
	Family                Family               `json:"family"`
	Observer              Endpoint             `json:"observer"`
	ObservedAt            time.Time            `json:"observed_at"`
	Availability          Availability         `json:"availability"`
	Outcome               Outcome              `json:"outcome"`
	Reason                string               `json:"reason"`
	Path                  Path                 `json:"path"`
	HTTPStatus            int                  `json:"http_status,omitempty"`
	ResponseBody          string               `json:"response_body,omitempty"`
	DNSAddresses          []netip.Addr         `json:"dns_addresses,omitempty"`
	PublicIP              netip.Addr           `json:"public_ip,omitzero"`
	SSHVersion            string               `json:"ssh_version,omitempty"`
	Distribution          []DistributionSample `json:"distribution,omitempty"`
	DistributionProviders []ProviderShare      `json:"distribution_providers,omitempty"`
	DistributionCaptures  []CaptureReady       `json:"distribution_captures,omitempty"`
	TransitCaptures       []CaptureReady       `json:"transit_captures,omitempty"`
	CloudflarePool        *PoolHealth          `json:"cloudflare_pool,omitempty"`
}

// ProviderIngress separates selection policy from verified capture mapping.
type ProviderIngress struct {
	ConnectionID   string    `json:"connection_id"`
	Family         Family    `json:"family"`
	Bridge         string    `json:"bridge"`
	PortInterface  string    `json:"port_interface"`
	DestinationMAC string    `json:"destination_mac"`
	Tier           uint8     `json:"tier"`
	Weight         int       `json:"weight"`
	Eligible       bool      `json:"eligible"`
	ObservedAt     time.Time `json:"observed_at"`
}

// DistributionPlan requires provider policy and explicit downstream probes.
type DistributionPlan struct {
	HashMode          string                   `json:"hash_mode"`
	ActiveTier        uint8                    `json:"active_tier"`
	ObservedAt        time.Time                `json:"observed_at"`
	RoutingGeneration uint64                   `json:"routing_generation"`
	Providers         []ProviderIngress        `json:"providers"`
	Transit           []ProviderIngress        `json:"transit"`
	Calibration       *DistributionCalibration `json:"calibration"`
	Requests          []CheckSpec              `json:"requests"`
}

// DistributionCalibration binds reviewed count bounds to one complete
// selection policy.
type DistributionCalibration struct {
	HashMode   string               `json:"hash_mode"`
	ActiveTier uint8                `json:"active_tier"`
	Samples    int                  `json:"samples"`
	Providers  []CalibratedProvider `json:"providers"`
}

// CalibratedProvider requires explicit count bounds for its configured
// tier and weight.
type CalibratedProvider struct {
	ConnectionID string `json:"connection_id"`
	Tier         uint8  `json:"tier"`
	Weight       int    `json:"weight"`
	MinSamples   int    `json:"min_samples"`
	MaxSamples   int    `json:"max_samples"`
}

// TCPIngress records an actual initial TCP packet addressed to a verified
// provider endpoint.
type TCPIngress struct {
	At              time.Time  `json:"at"`
	Source          netip.Addr `json:"source"`
	Destination     netip.Addr `json:"destination"`
	SourcePort      uint16     `json:"source_port"`
	Sequence        uint32     `json:"sequence"`
	DestinationPort uint16     `json:"destination_port"`
	DestinationMAC  string     `json:"destination_mac"`
	ConnectionID    string     `json:"connection_id"`
}

// CaptureReady records the kernel mapping and socket binding before probes.
type CaptureReady struct {
	ConnectionID    string             `json:"connection_id"`
	Interface       string             `json:"interface"`
	PortInterface   string             `json:"port_interface"`
	DestinationMAC  string             `json:"destination_mac"`
	At              time.Time          `json:"at"`
	FinishedAt      time.Time          `json:"finished_at,omitzero"`
	Statistics      *CaptureStatistics `json:"statistics,omitempty"`
	StatisticsError string             `json:"statistics_error,omitempty"`
	ReaderError     string             `json:"reader_error,omitempty"`
}

// CaptureStatistics includes counters from a successful native socket query.
type CaptureStatistics struct {
	Packets          uint32 `json:"packets"`
	Drops            uint32 `json:"drops"`
	FreezeQueueCount uint32 `json:"freeze_queue_count"`
}

// ProviderShare reports configured weights and actual request counts.
type ProviderShare struct {
	Provider ProviderIngress `json:"provider"`
	Samples  int             `json:"samples"`
}

// PoolOrigin includes the origin name omitted from the SDK's fixed IP field.
type PoolOrigin struct {
	Name   string                                                 `json:"name"`
	Health load_balancers.PoolHealthGetResponsePOPHealthOriginsIP `json:"health"`
}

// PoolRegion includes the location name omitted from the SDK's fixed region
// fields.
type PoolRegion struct {
	Name    string       `json:"name"`
	Healthy bool         `json:"healthy"`
	Origins []PoolOrigin `json:"origins"`
}

// PoolHealth stores the latest pool results from the configured account.
type PoolHealth struct {
	ID      string       `json:"id"`
	Regions []PoolRegion `json:"regions"`
}
