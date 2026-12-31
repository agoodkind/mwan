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

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type ctLab struct {
	runner.DestinationHost
	pid      int
	active   int
	peak     int
	control  bool
	fault    string
	released []uint16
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
		{"healthy", nil, 4096},
		{"duplicate", errCTObservation, 2554},
		{"partial", errCTObservation, 2554},
		{"residual", errCTObservation, 4096},
		{"restart", errCTRestart, 4096},
		{"preexisting", errCTDirty, 0},
	} {
		t.Run(
			tc.fault,
			func(t *testing.T) {
				lab := &ctLab{pid: 1234, fault: tc.fault}
				wantRelease := []uint16{1, 4}
				if tc.fault == "preexisting" {
					lab.active = 1
					wantRelease = nil
				}

				session := runner.ConntrackSession{
					VSwitchdPID: lab.VSwitchdPID,
					Dump:        lab.Dump,
					ReleaseUDP:  lab.ReleaseUDP,
				}
				test := ctRun{session: session, sender: lab, pid: lab.pid, mtu: 1500}
				err := test.exercise(t.Context())
				if !errors.Is(err, tc.want) || lab.peak != tc.peak ||
					!slices.Equal(lab.released, wantRelease) {
					t.Fatalf(
						"error=%v peak=%d released=%v, want %v %d %v",
						err,
						lab.peak,
						lab.released,
						tc.want,
						tc.peak,
						wantRelease,
					)
				}
			},
		)
	}
}
