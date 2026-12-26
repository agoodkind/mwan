package runner_test

import (
	"net/netip"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestEvaluate(t *testing.T) {
	t.Parallel()

	good := runner.StreamReport{Name: "ipv4-out", Sent: 100, Received: 100}
	with := func(change func(*runner.StreamReport)) []runner.StreamReport {
		bad := good
		change(&bad)

		// Place the passing stream first to verify that
		// Evaluate checks every stream in the slice.
		return []runner.StreamReport{good, bad}
	}

	tests := []struct {
		name         string
		reports      []runner.StreamReport
		routeRemoved bool
		samples      uint64
		want         runner.Status
	}{
		{"all arrived", []runner.StreamReport{good}, false, 2, runner.StatusPass},
		{
			"lost packets",
			with(func(r *runner.StreamReport) {
				r.Received = 95
				r.Lost = 5
			}),
			false,
			2,
			runner.StatusFail,
		},
		{
			"send errors",
			with(func(r *runner.StreamReport) { r.SendErrors = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong source",
			with(func(r *runner.StreamReport) { r.WrongSrc = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong destination",
			with(func(r *runner.StreamReport) { r.WrongDst = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"wrong ttl",
			with(func(r *runner.StreamReport) { r.WrongTTL = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{
			"nat port changed",
			with(func(r *runner.StreamReport) { r.PortChanged = 1 }),
			false,
			2,
			runner.StatusFail,
		},
		{"route removed", []runner.StreamReport{good}, true, 2, runner.StatusFail},
		{"no streams", nil, false, 2, runner.StatusNotMeasured},
		{
			"one stream sent nothing",
			with(func(r *runner.StreamReport) {
				r.Sent = 0
				r.Received = 0
			}),
			false,
			2,
			runner.StatusNotMeasured,
		},
		{"no card metrics", []runner.StreamReport{good}, false, 0, runner.StatusNotMeasured},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got := runner.Evaluate(
					runner.Test{ID: "bf2-example"},
					1500,
					tc.reports,
					tc.routeRemoved,
					tc.samples,
					nil,
					nil,
				)
				if got.Status != tc.want {
					t.Fatalf("status = %q (%s), want %q", got.Status, got.Reason, tc.want)
				}
			},
		)
	}
}

func TestDSCPToTrafficClass(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		dscp    uint8
		want    int
		wantErr bool
	}{
		{name: "zero", dscp: 0, want: 0, wantErr: false},
		{name: "af11", dscp: 10, want: 40, wantErr: false},
		{name: "ef", dscp: 46, want: 184, wantErr: false},
		{name: "max", dscp: 63, want: 252, wantErr: false},
		{name: "out of range", dscp: 64, want: 0, wantErr: true},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				got, err := runner.DSCPToTrafficClass(tc.dscp)
				if tc.wantErr {
					if err == nil {
						t.Fatalf("DSCPToTrafficClass(%d) = %d, want error", tc.dscp, got)
					}

					return
				}

				if err != nil {
					t.Fatalf("DSCPToTrafficClass(%d) unexpected error: %v", tc.dscp, err)
				}

				if got != tc.want {
					t.Fatalf("DSCPToTrafficClass(%d) = %d, want %d", tc.dscp, got, tc.want)
				}
			},
		)
	}
}

func TestValidateHostPort(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name    string
		port    runner.HostPort
		wantErr bool
	}{
		{
			name:    "physical port",
			port:    runner.HostPort{Namespace: "probe", Link: "nic0"},
			wantErr: false,
		},
		{
			name: "valid VLAN port",
			port: runner.HostPort{
				Namespace:  "probe",
				Link:       "nic0.100",
				ParentLink: "nic0",
				VLANID:     100,
			},
			wantErr: false,
		},
		{
			name:    "VLAN without parent",
			port:    runner.HostPort{Namespace: "probe", Link: "nic0.100", VLANID: 100},
			wantErr: true,
		},
		{
			name:    "parent without VLAN ID",
			port:    runner.HostPort{Namespace: "probe", Link: "nic0.100", ParentLink: "nic0"},
			wantErr: true,
		},
		{
			name: "VLAN ID above 4094",
			port: runner.HostPort{
				Namespace:  "probe",
				Link:       "nic0.4095",
				ParentLink: "nic0",
				VLANID:     4095,
			},
			wantErr: true,
		},
		{
			name: "physical port with valid neighbors",
			port: runner.HostPort{
				Namespace: "probe",
				Link:      "nic0",
				Neighbors: []runner.HostNeighbor{
					{IP: netip.MustParseAddr("10.100.0.1"), MAC: "00:00:5e:00:53:04"},
					{IP: netip.MustParseAddr("fd00:100::1"), MAC: "00:00:5e:00:53:04"},
				},
			},
			wantErr: false,
		},
		{
			name: "neighbor with invalid IP",
			port: runner.HostPort{
				Namespace: "probe",
				Link:      "nic0",
				Neighbors: []runner.HostNeighbor{
					{IP: netip.Addr{}, MAC: "00:00:5e:00:53:04"},
				},
			},
			wantErr: true,
		},
		{
			name: "neighbor with invalid MAC",
			port: runner.HostPort{
				Namespace:  "probe-vlan100",
				Link:       "nic0.100",
				ParentLink: "nic0",
				VLANID:     100,
				Neighbors: []runner.HostNeighbor{
					{IP: netip.MustParseAddr("10.100.0.1"), MAC: "not-a-mac"},
				},
			},
			wantErr: true,
		},
		{
			name: "neighbor with empty MAC",
			port: runner.HostPort{
				Namespace: "probe",
				Link:      "nic0",
				Neighbors: []runner.HostNeighbor{
					{IP: netip.MustParseAddr("10.100.0.1"), MAC: ""},
				},
			},
			wantErr: true,
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				err := runner.ValidateHostPort(tc.port)
				if tc.wantErr && err == nil {
					t.Fatalf("ValidateHostPort(%+v) = nil, want error", tc.port)
				}

				if !tc.wantErr && err != nil {
					t.Fatalf("ValidateHostPort(%+v) unexpected error: %v", tc.port, err)
				}
			},
		)
	}
}
