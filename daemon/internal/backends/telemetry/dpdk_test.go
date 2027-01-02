package telemetry_test

// Unit tests for the DPDK telemetry v2 Unix SOCK_SEQPACKET client verify
// absence handling when the socket does not exist and end-to-end JSON protocol
// decoding against an in-process SEQPACKET server on Linux.
//
// Example:
//
//	Input:  in-process unixpacket server returning ethdev stats, xstats, queues, and heap
//	Output: DPDKMetrics populated with port MTU, imissed, hairpin_out_of_buffer, and heap bytes

import (
	"context"
	"net"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/backends/telemetry"
)

const (
	dpdkTestStatsJSON = `{"/ethdev/stats":{"ipackets":500,"opackets":490,` +
		`"ibytes":32000,"obytes":31000,"imissed":7,"oerrors":2}}`
	dpdkTestXStatsJSON = `{"/ethdev/xstats":{"rx_out_of_buffer":4,"rx_phy_discard_packets":3,` +
		`"tx_phy_discard_packets":1,"hairpin_out_of_buffer":9}}`
	dpdkTestHeapJSON = `{"/eal/heap_info":{"Heap_totalsz_bytes":1073741824,` +
		`"Heap_freesz_bytes":536870912,"Alloc_size":536870912}}`
)

func TestReadDPDKTelemetryMissingSocketReturnsNil(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	missing := filepath.Join(t.TempDir(), "dpdk_telemetry.v2")
	got, err := telemetry.ReadDPDKTelemetry(ctx, missing)
	if err != nil {
		t.Fatalf("expected nil error for missing socket, got %v", err)
	}

	if got != nil {
		t.Fatalf("expected nil metrics for missing socket, got %+v", got)
	}
}

func TestReadDPDKTelemetrySeqpacketRoundTrip(t *testing.T) {
	t.Parallel()

	if runtime.GOOS != "linux" {
		t.Skip("AF_UNIX SOCK_SEQPACKET test requires Linux")
	}

	socketPath := filepath.Join(t.TempDir(), "dpdk_telemetry.v2")
	done := startTestDPDKServer(t, socketPath)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	got, err := telemetry.ReadDPDKTelemetry(ctx, socketPath)
	if err != nil {
		t.Fatalf("ReadDPDKTelemetry failed: %v", err)
	}

	<-done

	if got == nil || got.PID != 4100 || len(got.Ports) != 1 || len(got.Heaps) != 1 {
		t.Fatalf("unexpected DPDK response: %+v", got)
	}

	port := got.Ports[0]
	if port.Name != "0000:03:00.0" || port.MTU != 1650 || port.IMissed != 7 ||
		port.OErrors != 2 || port.RXOutOfBuffer != 4 || port.HairpinOutOfBuffer != 9 ||
		port.RXDescriptors != 2048 || port.TXDescriptors != 1024 {
		t.Fatalf("unexpected DPDK port metrics: %+v", port)
	}

	if got.Heaps[0].FreeBytes != 536870912 {
		t.Fatalf("unexpected DPDK heap free bytes: %+v", got.Heaps[0])
	}
}

func startTestDPDKServer(t *testing.T, socketPath string) <-chan struct{} {
	t.Helper()

	listener, err := net.Listen("unixpacket", socketPath)
	if err != nil {
		t.Fatalf("listen unixpacket: %v", err)
	}

	t.Cleanup(func() { _ = listener.Close() })

	responses := map[string]string{
		"/ethdev/list":         `{"/ethdev/list":[0]}`,
		"/ethdev/info,0":       `{"/ethdev/info":{"name":"0000:03:00.0","mtu":1650}}`,
		"/ethdev/stats,0":      dpdkTestStatsJSON,
		"/ethdev/xstats,0":     dpdkTestXStatsJSON,
		"/ethdev/rxq_info,0,0": `{"/ethdev/rxq_info":{"nb_desc":2048}}`,
		"/ethdev/txq_info,0,0": `{"/ethdev/txq_info":{"nb_desc":1024}}`,
		"/eal/heap_list":       `{"/eal/heap_list":[0]}`,
		"/eal/heap_info,0":     dpdkTestHeapJSON,
	}

	done := make(chan struct{})
	go func() {
		defer close(done)

		conn, acceptErr := listener.Accept()
		if acceptErr != nil {
			return
		}

		defer func() { _ = conn.Close() }()

		_, _ = conn.Write([]byte(`{"version":"DPDK 23.11","pid":4100,"max_output_len":16384}`))

		buf := make([]byte, 4096)

		for {
			readN, readErr := conn.Read(buf)
			if readErr != nil {
				return
			}

			reply, ok := responses[string(buf[:readN])]
			if !ok {
				reply = `{}`
			}

			if _, writeErr := conn.Write([]byte(reply)); writeErr != nil {
				return
			}
		}
	}()

	return done
}
