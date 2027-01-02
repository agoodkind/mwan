package ovs

import (
	"context"
	"encoding/json"
	"errors"
	"net/netip"
	"testing"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

func TestSpeedBenchmarkSpecs(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name           string
		tc             runner.Test
		wantID         string
		wantProto      string
		wantTarget     string
		wantParallel   int
		wantBitrate    string
		wantWatched    string
		wantPhaseNames []string
		wantReverse    []bool
		wantBidir      []bool
	}{
		{
			name:           "ipv6 nptv6 tcp speed",
			tc:             IPv6NPTv6TCPSpeed(),
			wantID:         "ipv6-nptv6-tcp-speed",
			wantProto:      "tcp",
			wantTarget:     "2001:db8:20::2",
			wantParallel:   16,
			wantBitrate:    "",
			wantWatched:    "::/0",
			wantPhaseNames: []string{"upload", "download", "bidirectional"},
			wantReverse:    []bool{false, true, false},
			wantBidir:      []bool{false, false, true},
		},
		{
			name:           "ipv6 nptv6 udp speed",
			tc:             IPv6NPTv6UDPSpeed(),
			wantID:         "ipv6-nptv6-udp-speed",
			wantProto:      "udp",
			wantTarget:     "2001:db8:20::2",
			wantParallel:   16,
			wantBitrate:    "0",
			wantWatched:    "::/0",
			wantPhaseNames: []string{"upload", "download", "bidirectional", "gso-bidirectional"},
			wantReverse:    []bool{false, true, false, false},
			wantBidir:      []bool{false, false, true, true},
		},
		{
			name:           "ipv4 tcp unidirectional speed",
			tc:             IPv4TCPUnidirectionalSpeed(),
			wantID:         "ipv4-tcp-unidirectional-speed",
			wantProto:      "tcp",
			wantTarget:     "198.51.100.2",
			wantParallel:   16,
			wantBitrate:    "",
			wantWatched:    "0.0.0.0/0",
			wantPhaseNames: []string{"upload", "download"},
			wantReverse:    []bool{false, true},
			wantBidir:      []bool{false, false},
		},
		{
			name:           "ipv4 udp unidirectional speed",
			tc:             IPv4UDPUnidirectionalSpeed(),
			wantID:         "ipv4-udp-unidirectional-speed",
			wantProto:      "udp",
			wantTarget:     "198.51.100.2",
			wantParallel:   16,
			wantBitrate:    "0",
			wantWatched:    "0.0.0.0/0",
			wantPhaseNames: []string{"upload", "download"},
			wantReverse:    []bool{false, true},
			wantBidir:      []bool{false, false},
		},
	}

	for _, item := range cases {
		t.Run(
			item.name,
			func(t *testing.T) {
				t.Parallel()

				if item.tc.ID != item.wantID {
					t.Fatalf("ID = %q, want %q", item.tc.ID, item.wantID)
				}

				if item.tc.WatchedRoute != netip.MustParsePrefix(item.wantWatched) {
					t.Fatalf("WatchedRoute = %s, want %s", item.tc.WatchedRoute, item.wantWatched)
				}

				if len(item.tc.MTUs) != 2 || item.tc.MTUs[0] != 1500 || item.tc.MTUs[1] != 1600 {
					t.Fatalf("MTUs = %v, want [1500 1600]", item.tc.MTUs)
				}

				if item.tc.Offload == nil || !item.tc.Offload.RequireOffloadedFlows {
					t.Fatalf("Offload = %+v, want RequireOffloadedFlows=true", item.tc.Offload)
				}

				if item.tc.Throughput == nil {
					t.Fatal("Throughput = nil, want non-nil")
				}

				tp := item.tc.Throughput
				if tp.Protocol != item.wantProto || tp.TargetAddr != item.wantTarget ||
					tp.ServerBind != item.wantTarget || tp.Duration != 60*time.Second ||
					tp.ParallelStreams != item.wantParallel || tp.Bitrate != item.wantBitrate {
					t.Fatalf("Throughput = %+v, unexpected fields", tp)
				}

				if len(tp.Phases) != len(item.wantPhaseNames) {
					t.Fatalf("len(Phases) = %d, want %d", len(tp.Phases), len(item.wantPhaseNames))
				}

				for idx, phase := range tp.Phases {
					if phase.Name != item.wantPhaseNames[idx] ||
						phase.Reverse != item.wantReverse[idx] ||
						phase.Bidirectional != item.wantBidir[idx] {
						t.Fatalf("Phases[%d] = %+v, unexpected phase config", idx, phase)
					}
				}
			},
		)
	}
}

func TestIPv6SpeedUsesSlash56NPTv6Config(t *testing.T) {
	t.Parallel()

	var doc struct {
		Interfaces struct {
			OVS struct {
				OpenFlow struct {
					Flow []struct {
						Name  string `json:"name"`
						Match struct {
							IPv6Src string `json:"ipv6-src"`
							IPv6Dst string `json:"ipv6-dst"`
						} `json:"match"`
					} `json:"flow"`
				} `json:"openflow"`
			} `json:"goodkind-mwan-steering:ovs"`
			Interface []struct {
				Name string `json:"name"`
				IPv6 *struct {
					Translation *struct {
						Mode  string `json:"mode"`
						NPTv6 *struct {
							InternalPrefix string `json:"internal-prefix"`
							ExternalPrefix string `json:"external-prefix"`
						} `json:"nptv6"`
					} `json:"goodkind-mwan-steering:translation"`
				} `json:"ietf-ip:ipv6"`
			} `json:"interface"`
		} `json:"ietf-interfaces:interfaces"`
	}

	if err := json.Unmarshal(speedNPTv656NetworkJSON, &doc); err != nil {
		t.Fatalf("unmarshal speed_nptv6_56_network.json: %v", err)
	}

	foundOut := false
	foundReturn := false

	for _, flow := range doc.Interfaces.OVS.OpenFlow.Flow {
		if flow.Name == "prefix-out" && flow.Match.IPv6Src == "fd00:10::/56" {
			foundOut = true
		}

		if flow.Name == "prefix-return" && flow.Match.IPv6Dst == "2001:db8:10::/56" {
			foundReturn = true
		}
	}

	if !foundOut || !foundReturn {
		t.Fatalf(
			"prefix flows /56 match = (out=%t return=%t), want both true",
			foundOut,
			foundReturn,
		)
	}

	foundNPT := false

	for _, iface := range doc.Interfaces.Interface {
		if iface.IPv6 == nil || iface.IPv6.Translation == nil ||
			iface.IPv6.Translation.NPTv6 == nil {
			continue
		}

		npt := iface.IPv6.Translation.NPTv6
		if npt.InternalPrefix == "fd00:10::/56" && npt.ExternalPrefix == "2001:db8:10::/56" {
			foundNPT = true
		}
	}

	if !foundNPT {
		t.Fatal("speed_nptv6_56_network.json missing /56 NPTv6 translation entry")
	}
}

func TestSpeedConfigsBypassCTForISPHealthICMP(t *testing.T) {
	t.Parallel()

	type openFlowEntry struct {
		Name     string `json:"name"`
		Table    int    `json:"table"`
		Priority int    `json:"priority"`
		Match    struct {
			InPort   string `json:"in-port"`
			Protocol string `json:"protocol"`
			IPv4Dst  string `json:"ipv4-dst"`
		} `json:"match"`
		Action []struct {
			Output string `json:"output"`
		} `json:"action"`
	}

	cases := []struct {
		name string
		raw  []byte
	}{
		{name: "speed_network.json", raw: speedNetworkJSON},
		{name: "speed_nptv6_56_network.json", raw: speedNPTv656NetworkJSON},
	}

	for _, item := range cases {
		t.Run(
			item.name,
			func(t *testing.T) {
				t.Parallel()

				var doc struct {
					Interfaces struct {
						OVS struct {
							OpenFlow struct {
								Flow []openFlowEntry `json:"flow"`
							} `json:"openflow"`
						} `json:"goodkind-mwan-steering:ovs"`
					} `json:"ietf-interfaces:interfaces"`
				}

				if err := json.Unmarshal(item.raw, &doc); err != nil {
					t.Fatalf("unmarshal %s: %v", item.name, err)
				}

				var icmpFlow, sharedReturn *openFlowEntry

				for idx := range doc.Interfaces.OVS.OpenFlow.Flow {
					flow := &doc.Interfaces.OVS.OpenFlow.Flow[idx]
					switch flow.Name {
					case "isp-icmp-in":
						icmpFlow = flow
					case "shared-return":
						sharedReturn = flow
					}
				}

				if icmpFlow == nil || sharedReturn == nil {
					t.Fatalf(
						"missing flows: isp-icmp-in=%v shared-return=%v",
						icmpFlow != nil,
						sharedReturn != nil,
					)
				}

				if icmpFlow.Table != 0 || icmpFlow.Priority <= sharedReturn.Priority {
					t.Fatalf(
						"isp-icmp-in = (table=%d priority=%d), want table=0 priority > shared-return (%d)",
						icmpFlow.Table,
						icmpFlow.Priority,
						sharedReturn.Priority,
					)
				}

				if icmpFlow.Match.InPort != "p0" || icmpFlow.Match.Protocol != "icmp" ||
					icmpFlow.Match.IPv4Dst != "203.0.113.10" ||
					len(icmpFlow.Action) != 1 || icmpFlow.Action[0].Output != "en3f0pf0sf12" {
					t.Fatalf(
						"isp-icmp-in match/action = %+v, want direct p0->en3f0pf0sf12 ICMP rule",
						icmpFlow,
					)
				}
			},
		)
	}
}

func TestSustainedSoakSpecAndAction(t *testing.T) {
	t.Parallel()

	tc := SustainedSoak()
	if tc.ID != "sustained-soak" {
		t.Fatalf("ID = %q, want sustained-soak", tc.ID)
	}

	if len(tc.Streams) != 4 {
		t.Fatalf("len(Streams) = %d, want 4", len(tc.Streams))
	}

	if tc.Offload == nil || tc.Offload.MaxChipInternalOOBDelta == nil ||
		*tc.Offload.MaxChipInternalOOBDelta != 0 ||
		tc.Offload.MaxHairpinOOBDelta == nil || *tc.Offload.MaxHairpinOOBDelta != 0 {
		t.Fatalf(
			"Offload = %+v, want MaxChipInternalOOBDelta=0 and MaxHairpinOOBDelta=0",
			tc.Offload,
		)
	}

	var gotDuration time.Duration

	action := newSustainedSoakAction(
		sustainedSoakDuration,
		func(_ context.Context, dur time.Duration) error {
			gotDuration = dur

			return nil
		},
	)

	if err := action(context.Background(), nil, nil); err != nil {
		t.Fatalf("action unexpected error: %v", err)
	}

	if gotDuration != 600*time.Second {
		t.Fatalf("soak wait duration = %s, want 600s", gotDuration)
	}

	wantErr := errors.New("canceled")
	cancelAction := newSustainedSoakAction(
		sustainedSoakDuration,
		func(_ context.Context, _ time.Duration) error {
			return wantErr
		},
	)

	if err := cancelAction(context.Background(), nil, nil); !errors.Is(err, wantErr) {
		t.Fatalf("cancelAction err = %v, want %v", err, wantErr)
	}
}
