package ovs

// A partial connection dump must fail the test even if all echoes arrive.
// For example, one missing reply offload flag at 2,554 active destinations
// must trigger cleanup of both the IPv6 connections and the IPv4 control.

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"slices"
	"strings"
	"testing"
	"testing/synctest"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type ctLab struct {
	runner.DestinationHost
	pid       int
	active    int
	limit     int
	measured  []int
	confirmed bool
	peak      int
	control   bool
	fault     string
	released  []uint16
	reads     uint64
}

func (lab *ctLab) metrics(context.Context) (runner.CardMetricsSample, error) {
	if lab.active != 0 || lab.control {
		return runner.CardMetricsSample{}, errors.New("read metrics before removing connections")
	}

	lab.reads++
	sample := runner.CardMetricsSample{SampleSequence: lab.reads, DPFlowsOffloadedMeasured: true}
	switch lab.reads {
	case 2:
		sample.SampleSequence = 1
	case 3:
		sample.DPFlowsOffloadedMeasured = false
	case 4:
		sample.ActiveAlerts = []string{ctCollectorAlert}
	case 5:
		sample.ActiveAlerts = []string{dpCollectorAlert}
	}

	if lab.fault == "collector" {
		sample.DPFlowsOffloadedMeasured = false
	}

	return sample, nil
}

func (lab *ctLab) VSwitchdPID() (int, error) { return lab.pid, nil }

func (lab *ctLab) EchoDestinations(_ context.Context, stream runner.Stream, _, count int) error {
	if stream.Packet.Dst.Addr().Is4() {
		lab.control = true

		return nil
	}

	lab.active = count
	lab.peak = max(lab.peak, count)

	return nil
}

func (lab *ctLab) Counts() (runner.CTCounts, error) {
	active := lab.active
	if lab.control {
		active++
	}

	counts := runner.CTCounts{Active: active, Both: min(active, lab.limit)}
	if active <= ipv6CTBaseline {
		return counts, nil
	}

	lab.measured = append(lab.measured, active)
	switch lab.fault {
	case "missing":
		counts.Active--
	case "delayed":
		if len(lab.measured) == 1 {
			counts.Both--
		}
	case "unstable":
		if active == lab.limit && lab.confirmed {
			counts.Both--
		}

		lab.confirmed = lab.confirmed || active == lab.limit
	}

	return counts, nil
}

func (lab *ctLab) Dump() (string, error) {
	var dump strings.Builder
	if lab.control {
		dump.WriteString(
			"udp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=48840,dport=48841)," +
				"reply=(src=198.51.100.2,dst=203.0.113.10,sport=48841,dport=48840)," +
				"id=0,zone=4,status=0,mark=1,orig_offloaded:yes,reply_offloaded:yes\n",
		)
	}

	address := netip.MustParseAddr("2001:db8:20::1000")

	for index := range lab.active {
		dest := address
		flags := ",orig_offloaded:yes,reply_offloaded:yes"
		if index == 2553 {
			switch lab.fault {
			case "duplicate":
				dest = address.Prev()
			case "partial":
				flags = ",orig_offloaded:yes"
			}
		}

		fmt.Fprintf(
			&dump,
			"udp,orig=(src=2001:db8:10::2,dst=%s,sport=48840,dport=48841),"+
				"reply=(src=%s,dst=2001:db8:10::2,sport=48841,dport=48840),id=0,zone=1,status=0,mark=1%s\n",
			dest,
			dest,
			flags,
		)
		address = address.Next()
	}

	return dump.String(), nil
}

func (lab *ctLab) ReleaseUDP(zone uint16, source netip.AddrPort, destinationPort uint16) error {
	lab.released = append(lab.released, zone)
	if destinationPort != 48841 || source.Port() != 48840 {
		return errors.New("unexpected UDP ports")
	}

	if zone == 1 && source.Addr().Is6() {
		lab.active = 0
		switch lab.fault {
		case "residual":
			lab.active = 1
		case "restart":
			lab.pid++
		}
	} else if zone == 4 && source.Addr().Is4() {
		lab.control = false
	}

	return nil
}

func TestIPv6CTCeiling(t *testing.T) {
	for _, tc := range []struct {
		fault string
		want  error
		peak  int
	}{
		{"healthy", nil, 8192},
		{"collector", context.DeadlineExceeded, 8192},
		{"missing", errCTObservation, 8192},
		{"unstable", errCTUnstable, 8192},
		{"delayed", nil, 8192},
		{"duplicate", errCTObservation, 2554},
		{"partial", errCTObservation, 2554},
		{"residual", errCTObservation, 8192},
		{"restart", errCTRestart, 8192},
		{"preexisting", errCTDirty, 0},
	} {
		t.Run(
			tc.fault,
			func(t *testing.T) {
				lab := &ctLab{pid: 1234, fault: tc.fault, limit: 5167}
				if tc.fault == "preexisting" {
					lab.active = 1
				}

				session := runner.ConntrackSession{
					VSwitchdPID: lab.VSwitchdPID,
					Dump:        lab.Dump,
					Counts:      lab.Counts,
					ReleaseUDP:  lab.ReleaseUDP,
				}
				test := ctRun{
					session: session,
					sender:  lab,
					pid:     lab.pid,
					mtu:     1500,
					metrics: lab.metrics,
				}
				var err error
				synctest.Test(
					t,
					func(t *testing.T) {
						err = test.exercise(t.Context())
					},
				)
				if !errors.Is(err, tc.want) || lab.peak != tc.peak {
					t.Fatalf("error=%v peak=%d, want %v %d", err, lab.peak, tc.want, tc.peak)
				}

				if tc.fault == "preexisting" {
					if len(lab.released) != 0 {
						t.Fatal("removed an existing connection")
					}

					return
				}

				if !slices.Contains(lab.released, 1) || !slices.Contains(lab.released, 4) ||
					lab.control {
					t.Fatalf("missing cleanup: %v", lab.released)
				}

				if tc.want == nil {
					if lab.reads < 6 {
						t.Fatal("completed before both collectors recovered")
					}

					last := len(lab.measured)
					want := []int{lab.limit, lab.limit + 1, lab.limit + 1}
					if last < len(want) || !slices.Equal(lab.measured[last-len(want):], want) {
						t.Fatalf("boundary observations = %v, want suffix %v", lab.measured, want)
					}
				}
			},
		)
	}
}
