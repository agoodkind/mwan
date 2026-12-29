package ovs

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

type fakeRejectIndirectGateway struct {
	runner.Gateway

	hash         string
	afterHashes  []string
	hashCalls    int
	groupsOutput string
	checkErr     error
	checkCalls   int
	reloadCalls  int
}

func (g *fakeRejectIndirectGateway) LoadedNetworkHash(context.Context) (string, error) {
	g.hashCalls++
	if g.hashCalls > 1 && len(g.afterHashes) > 0 {
		idx := min(g.hashCalls-2, len(g.afterHashes)-1)

		return g.afterHashes[idx], nil
	}

	return g.hash, nil
}

func (g *fakeRejectIndirectGateway) DumpGroups(context.Context, string) (string, error) {
	return g.groupsOutput, nil
}

func (g *fakeRejectIndirectGateway) CheckNetwork(context.Context, []byte) (string, error) {
	g.checkCalls++

	return "", g.checkErr
}

func (g *fakeRejectIndirectGateway) ReloadDaemon(
	context.Context,
	*runner.GatewayConfig,
) error {
	g.reloadCalls++

	return nil
}

func TestGroupIndirectRejectDHCPSpec(t *testing.T) {
	t.Parallel()

	tc := GroupIndirectRejectDHCP()
	if tc.ID != ovsGroupIndirectRejectDHCPID {
		t.Fatalf("ID = %q, want %q", tc.ID, ovsGroupIndirectRejectDHCPID)
	}

	if tc.DHCPv4Server == nil || tc.DHCPv6Server == nil || tc.ActionBeforeTraffic ||
		len(tc.Streams) != 4 {
		t.Fatalf(
			"spec = (dhcp4=%t dhcp6=%t actionBefore=%t streams=%d), want true/true/false/4",
			tc.DHCPv4Server != nil,
			tc.DHCPv6Server != nil,
			tc.ActionBeforeTraffic,
			len(tc.Streams),
		)
	}
}

func TestGroupIndirectRejectDHCPHappyPath(t *testing.T) {
	t.Parallel()

	gw := &fakeRejectIndirectGateway{
		hash: "abc123",
		groupsOutput: "OFPST_GROUP_DESC reply (OF1.5):\n" +
			" " + groupIndirectGroup1Token + ",bucket=bucket_id:1,actions=resubmit(,21)\n" +
			" " + groupIndirectGroup2Token + ",bucket=bucket_id:1,actions=resubmit(,22)\n",
		checkErr: errors.New(rejectIndirectMsgFragment),
	}

	if err := verifyIndirectRejectDHCPAction(t.Context(), nil, gw); err != nil {
		t.Fatalf("verifyIndirectRejectDHCPAction() unexpected error: %v", err)
	}

	if gw.checkCalls != 3 || gw.reloadCalls != 4 {
		t.Fatalf("checkCalls=%d reloadCalls=%d, want 3/4", gw.checkCalls, gw.reloadCalls)
	}
}

func TestGroupIndirectRejectDHCPDetectsAcceptedConfig(t *testing.T) {
	t.Parallel()

	gwAcceptedCheck := &fakeRejectIndirectGateway{
		hash: "abc123",
		groupsOutput: " " + groupIndirectGroup1Token + ",bucket=bucket_id:1,actions=resubmit(,21)\n" +
			" " + groupIndirectGroup2Token + ",bucket=bucket_id:1,actions=resubmit(,22)\n",
		checkErr: nil,
	}
	if err := verifyIndirectRejectDHCPAction(t.Context(), nil, gwAcceptedCheck); !errors.Is(
		err,
		errIndirectDHCPCheckAccepted,
	) {
		t.Fatalf("accepted check-network error = %v, want %v", err, errIndirectDHCPCheckAccepted)
	}

	gwAcceptedReload := &fakeRejectIndirectGateway{
		hash:        "abc123",
		afterHashes: []string{"changed-hash"},
		groupsOutput: " " + groupIndirectGroup1Token + ",bucket=bucket_id:1,actions=resubmit(,21)\n" +
			" " + groupIndirectGroup2Token + ",bucket=bucket_id:1,actions=resubmit(,22)\n",
		checkErr: errors.New(rejectIndirectMsgFragment),
	}
	if err := verifyIndirectRejectDHCPAction(t.Context(), nil, gwAcceptedReload); !errors.Is(
		err,
		errIndirectDHCPReloadAccepted,
	) {
		t.Fatalf("accepted reload error = %v, want %v", err, errIndirectDHCPReloadAccepted)
	}
}
