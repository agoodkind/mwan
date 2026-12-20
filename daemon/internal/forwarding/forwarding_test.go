package forwarding_test

import (
	"testing"

	"goodkind.io/mwan/daemon/internal/forwarding"
)

func TestFamilyStatusState(t *testing.T) {
	t.Parallel()

	cases := []struct {
		name   string
		status forwarding.FamilyStatus
		want   forwarding.State
	}{
		{
			name: "unknown maps to false for both families",
			status: forwarding.FamilyStatus{
				IPv4: forwarding.StatusUnknown,
				IPv6: forwarding.StatusUnknown,
			},
			want: forwarding.State{IPv4: false, IPv6: false},
		},
		{
			name: "down maps to false for both families",
			status: forwarding.FamilyStatus{
				IPv4: forwarding.StatusDown,
				IPv6: forwarding.StatusDown,
			},
			want: forwarding.State{IPv4: false, IPv6: false},
		},
		{
			name: "up maps to true for both families",
			status: forwarding.FamilyStatus{
				IPv4: forwarding.StatusUp,
				IPv6: forwarding.StatusUp,
			},
			want: forwarding.State{IPv4: true, IPv6: true},
		},
		{
			name: "mixed ipv4 up and ipv6 unknown",
			status: forwarding.FamilyStatus{
				IPv4: forwarding.StatusUp,
				IPv6: forwarding.StatusUnknown,
			},
			want: forwarding.State{IPv4: true, IPv6: false},
		},
		{
			name: "mixed ipv4 down and ipv6 up",
			status: forwarding.FamilyStatus{
				IPv4: forwarding.StatusDown,
				IPv6: forwarding.StatusUp,
			},
			want: forwarding.State{IPv4: false, IPv6: true},
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()
				if got := tc.status.State(); got != tc.want {
					t.Fatalf("FamilyStatus(%+v).State() = %+v, want %+v", tc.status, got, tc.want)
				}
			},
		)
	}
}
