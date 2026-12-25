package kernel

import (
	"context"
	"errors"
	"testing"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"

	"goodkind.io/mwan/daemon/internal/forwarding"
)

func steerRuleForProto(proto byte) *nftables.Rule {
	return &nftables.Rule{
		Exprs: []expr.Any{
			&expr.Meta{Key: expr.MetaKeyNFPROTO, SourceRegister: false, Register: 1},
			&expr.Cmp{Op: expr.CmpOpEq, Register: 1, Data: []byte{proto}},
		},
	}
}

func TestPreservedForwardingParsesSteerRules(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	wantErr := errors.New("netlink permission denied")

	tests := []struct {
		name    string
		rules   []*nftables.Rule
		readErr error
		want    forwarding.State
		wantErr error
	}{
		{
			name:    "missing table reports cold start",
			readErr: unix.ENOENT,
			want:    forwarding.State{IPv4: false, IPv6: false},
		},
		{
			name:  "ipv4 rule only",
			rules: []*nftables.Rule{steerRuleForProto(byte(unix.NFPROTO_IPV4))},
			want:  forwarding.State{IPv4: true, IPv6: false},
		},
		{
			name:  "ipv6 rule only",
			rules: []*nftables.Rule{steerRuleForProto(byte(unix.NFPROTO_IPV6))},
			want:  forwarding.State{IPv4: false, IPv6: true},
		},
		{
			name: "dual stack rules",
			rules: []*nftables.Rule{
				steerRuleForProto(byte(unix.NFPROTO_IPV4)),
				steerRuleForProto(byte(unix.NFPROTO_IPV6)),
			},
			want: forwarding.State{IPv4: true, IPv6: true},
		},
		{
			name:    "unexpected netlink error propagates",
			readErr: wantErr,
			want:    forwarding.State{IPv4: false, IPv6: false},
			wantErr: wantErr,
		},
	}

	for _, tc := range tests {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				dp := Dataplane{
					readRules: func() ([]*nftables.Rule, error) {
						return tc.rules, tc.readErr
					},
				}

				got, err := dp.PreservedForwarding(ctx)
				if tc.wantErr != nil {
					if !errors.Is(err, tc.wantErr) {
						t.Fatalf("error = %v, want %v", err, tc.wantErr)
					}
				} else if err != nil {
					t.Fatalf("unexpected error: %v", err)
				}

				if got != tc.want {
					t.Fatalf("got %+v, want %+v", got, tc.want)
				}
			},
		)
	}
}
