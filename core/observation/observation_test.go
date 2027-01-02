package observation_test

import (
	"context"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"testing"
	"time"

	"goodkind.io/mwan/core/observation"
)

type fakeObservationBackend struct {
	httpResult  observation.HTTPProbeResult
	httpErr     error
	routeResult observation.RouteResult
	routeFound  bool
	routeErr    error
}

func (f fakeObservationBackend) HTTPProbe(
	_ context.Context,
	_ observation.HTTPProbeSpec,
) (observation.HTTPProbeResult, error) {
	return f.httpResult, f.httpErr
}

func (fakeObservationBackend) DNSProbe(
	_ context.Context,
	_ observation.DNSProbeSpec,
) (observation.DNSProbeResult, error) {
	return observation.DNSProbeResult{}, nil
}

func (fakeObservationBackend) PingProbe(
	_ context.Context,
	_ string,
	_ netip.Addr,
	_ netip.Addr,
	_ time.Duration,
) (observation.PingProbeResult, error) {
	return observation.PingProbeResult{}, nil
}

func (fakeObservationBackend) DialProbe(
	_ context.Context,
	_ string,
	_ netip.Addr,
	_ string,
	_ string,
	_ time.Duration,
) (net.Conn, error) {
	return nil, nil
}

func (f fakeObservationBackend) RouteLookup(
	_ context.Context,
	_ *slog.Logger,
	_ string,
	_ string,
	_ string,
	_ uint32,
) (observation.RouteResult, bool, error) {
	return f.routeResult, f.routeFound, f.routeErr
}

func (fakeObservationBackend) CloudflarePoolHealth(
	_ context.Context,
	_ string,
	_ string,
	_ string,
) (observation.PoolHealth, observation.Availability, string) {
	return observation.PoolHealth{}, observation.AvailabilityMissing, "unconfigured"
}

func (fakeObservationBackend) OpenIngressCapture(
	_ context.Context,
	_ *slog.Logger,
	_ observation.ProviderIngress,
	_ int,
	_ chan<- struct{},
) (observation.IngressCapture, error) {
	return observation.IngressCapture{}, nil
}

func TestExecutorRunsHTTPProbeInMemory(t *testing.T) {
	t.Parallel()

	machineIDFile := filepath.Join(t.TempDir(), "machine-id")
	if err := os.WriteFile(machineIDFile, []byte("test-machine-1\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	backend := fakeObservationBackend{
		httpResult: observation.HTTPProbeResult{
			Source:      netip.MustParseAddr("192.0.2.10"),
			Destination: netip.MustParseAddr("198.51.100.1"),
			StatusCode:  200,
			Body:        "ok",
		},
		routeResult: observation.RouteResult{
			OIF:     "enwan0",
			Gateway: "192.0.2.1",
		},
		routeFound: true,
	}

	executor := observation.NewExecutor(
		observation.RuntimeConfig{
			MachineIDPath: machineIDFile,
			Backend:       backend,
		},
		slog.Default(),
	)

	spec := observation.CheckSpec{
		ID:        "http-check",
		Dimension: observation.DimensionDownstreamApplication,
		Operation: observation.OperationHTTP,
		Target:    "http://example.test/health",
		Family:    observation.FamilyIPv4,
		Observer: observation.Endpoint{
			Kind:      observation.EndpointLocal,
			MachineID: "test-machine-1",
		},
		TimeoutSeconds:     5,
		MaxAgeSeconds:      60,
		ExpectedHTTPStatus: []int{200},
		ExpectedBody:       "ok",
	}

	result := executor.Run(t.Context(), spec)
	if !observation.RequiredPassed(spec, result, time.Now()) {
		t.Fatalf("expected HTTP check to pass, got %+v", result)
	}
}
