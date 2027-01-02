package ovs

// Unit tests for incremental OpenFlow flow diffs, bundle staging order,
// long-lived OVSDB client reuse, and select group watch properties.

import (
	"context"
	"encoding/binary"
	"errors"
	"net"
	"slices"
	"testing"
	"time"

	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/daemon/internal/backends/openflow"
)

func TestFlowChangesIncrementalDiff(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	ports := map[string]uint32{"wan0": 1, "wan1": 2}

	keepRule := ovsconfig.Flow{
		Name:     "keep",
		Table:    0,
		Priority: 100,
		Match:    &ovsconfig.Match{InPort: "wan0"},
		Actions:  []ovsconfig.Action{{ID: 1, Output: "wan1"}},
	}
	modifyBefore := ovsconfig.Flow{
		Name:     "modify",
		Table:    0,
		Priority: 200,
		Match:    &ovsconfig.Match{InPort: "wan1"},
		Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
	}
	modifyAfter := ovsconfig.Flow{
		Name:     "modify",
		Table:    0,
		Priority: 200,
		Match:    &ovsconfig.Match{InPort: "wan1"},
		Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
	}
	removeRule := ovsconfig.Flow{
		Name:     "remove",
		Table:    1,
		Priority: 50,
		Match:    &ovsconfig.Match{InPort: "wan0"},
		Actions:  []ovsconfig.Action{{ID: 1, Drop: &ovsconfig.Presence{}}},
	}
	addRule := ovsconfig.Flow{
		Name:     "add",
		Table:    2,
		Priority: 300,
		Match:    &ovsconfig.Match{InPort: "wan1"},
		Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
	}

	initialFlows, err := compileFlows(
		ctx,
		[]ovsconfig.Flow{keepRule, modifyBefore, removeRule},
		ports,
	)
	if err != nil {
		t.Fatalf("compile initial flows: %v", err)
	}

	desiredFlows, err := compileFlows(
		ctx,
		[]ovsconfig.Flow{keepRule, modifyAfter, addRule},
		ports,
	)
	if err != nil {
		t.Fatalf("compile desired flows: %v", err)
	}

	current := make(map[flowIdentity]flowContents, len(initialFlows)+1)
	for _, flow := range initialFlows {
		key, keyErr := ruleKey(
			flow.Cookie,
			flow.TableId,
			flow.Priority,
			flow.Match,
			flow.Instructions,
		)
		if keyErr != nil {
			t.Fatalf("ruleKey: %v", keyErr)
		}

		current[key.Identity()] = key.Contents()
	}

	// Unrelated foreign flow must remain untouched.
	current[openflow.NewFlowIdentity(5, 10, "")] = openflow.NewFlowContents(0x42, "")

	changes, err := flowChanges(current, desiredFlows)
	if err != nil {
		t.Fatalf("flowChanges: %v", err)
	}

	if len(changes) != 3 {
		t.Fatalf("got %d flow changes, want 3 (modify, add, delete)", len(changes))
	}

	byCommand := make(map[uint8]*openflow15.FlowMod, len(changes))
	for _, change := range changes {
		if change.Cookie == keepRule.Cookie() {
			t.Fatalf(
				"unchanged flow %q was included in diff: cmd=%d",
				keepRule.Name,
				change.Command,
			)
		}

		byCommand[change.Command] = change
	}

	modified, ok := byCommand[openflow15.FC_MODIFY_STRICT]
	if !ok {
		t.Fatal("missing FC_MODIFY_STRICT for modified flow")
	}

	if modified.Cookie != modifyAfter.Cookie() || modified.CookieMask != 0 {
		t.Fatalf(
			"modified flow cookie=%#x mask=%#x, want cookie=%#x mask=0",
			modified.Cookie,
			modified.CookieMask,
			modifyAfter.Cookie(),
		)
	}

	added, ok := byCommand[openflow15.FC_ADD]
	if !ok {
		t.Fatal("missing FC_ADD for added flow")
	}

	if added.Cookie != addRule.Cookie() || added.TableId != addRule.Table {
		t.Fatalf(
			"added flow cookie=%#x table=%d, want cookie=%#x table=%d",
			added.Cookie,
			added.TableId,
			addRule.Cookie(),
			addRule.Table,
		)
	}

	deleted, ok := byCommand[openflow15.FC_DELETE_STRICT]
	if !ok {
		t.Fatal("missing FC_DELETE_STRICT for removed flow")
	}

	if deleted.Cookie != removeRule.Cookie() || deleted.CookieMask != ^uint64(0) ||
		deleted.TableId != removeRule.Table || deleted.Priority != removeRule.Priority {
		t.Fatalf(
			"deleted flow table=%d priority=%d cookie=%#x mask=%#x",
			deleted.TableId,
			deleted.Priority,
			deleted.Cookie,
			deleted.CookieMask,
		)
	}

	if len(deleted.Match.Fields) != 1 {
		t.Fatalf("deleted flow match fields = %d, want 1", len(deleted.Match.Fields))
	}
}

func TestStageBundleOrdersDeletesAddsAndGroupDeletes(t *testing.T) {
	t.Parallel()

	ctx := t.Context()
	clientConn, serverConn := net.Pipe()
	defer clientConn.Close()
	defer serverConn.Close()

	delFlow := openflow15.NewFlowMod()
	delFlow.Command = openflow15.FC_DELETE_STRICT
	delFlow.TableId = 0

	modFlow := openflow15.NewFlowMod()
	modFlow.Command = openflow15.FC_MODIFY_STRICT
	modFlow.TableId = 0

	addFlow := openflow15.NewFlowMod()
	addFlow.Command = openflow15.FC_ADD
	addFlow.TableId = 1

	addGroup := openflow15.NewGroupMod()
	addGroup.Command = openflow15.OFPGC_ADD
	addGroup.GroupId = groupNamespace | 1

	delGroup := openflow15.NewGroupMod()
	delGroup.Command = openflow15.OFPGC_DELETE
	delGroup.GroupId = groupNamespace | 2

	type observed struct {
		xid uint32
	}

	gotCh := make(chan []observed, 1)
	errCh := make(chan error, 1)

	go func() {
		var order []observed

		for {
			header, _, err := readOpenFlow(ctx, serverConn)
			if err != nil {
				errCh <- err

				return
			}

			if header.Type == openflow15.Type_BarrierRequest {
				reply := openflow15.NewOfp15Header()
				reply.Type = openflow15.Type_BarrierReply
				reply.Xid = header.Xid
				if err := sendOpenFlow(ctx, serverConn, &reply); err != nil {
					errCh <- err

					return
				}

				gotCh <- order
				errCh <- nil

				return
			}

			order = append(order, observed{xid: header.Xid})
		}
	}()

	staged := make(map[uint32]util.Message)
	rejected, err := stageBundle(
		ctx,
		clientConn,
		[]*openflow15.FlowMod{addFlow, delFlow, modFlow},
		[]*openflow15.GroupMod{delGroup, addGroup},
		staged,
	)
	if err != nil || len(rejected) != 0 {
		t.Fatalf("stageBundle: err=%v rejected=%v", err, rejected)
	}

	if serverErr := <-errCh; serverErr != nil {
		t.Fatalf("mock switch: %v", serverErr)
	}

	order := <-gotCh

	gotXIDs := make([]uint32, len(order))
	for index, entry := range order {
		gotXIDs[index] = entry.xid
	}

	wantXIDs := []uint32{delFlow.Xid, addGroup.Xid, addFlow.Xid, modFlow.Xid, delGroup.Xid}
	if !slices.Equal(gotXIDs, wantXIDs) {
		t.Fatalf("bundle stage order XIDs = %v, want %v", gotXIDs, wantXIDs)
	}
}

func TestModuleReusesLongLivedOVSDBClient(t *testing.T) {
	t.Parallel()

	var dialed []*bridgeStatusDatabase
	var sockets []string

	mod := &module{
		connectDB: func(_ context.Context, socket string) (databaseClient, error) {
			db := newBridgeStatusDatabase()
			dialed = append(dialed, db)
			sockets = append(sockets, socket)

			return databaseClient{Client: db}, nil
		},
	}

	ctx := t.Context()
	first, err := mod.acquireDatabase(ctx, "/run/ovs/db1.sock")
	if err != nil {
		t.Fatalf("first acquireDatabase: %v", err)
	}

	if !first.Shared {
		t.Fatal("expected module OVSDB client to be marked shared")
	}

	second, err := mod.acquireDatabase(ctx, "/run/ovs/db1.sock")
	if err != nil {
		t.Fatalf("second acquireDatabase: %v", err)
	}

	if len(dialed) != 1 || second.Client != first.Client {
		t.Fatalf("dialed %d clients, want 1 reused client", len(dialed))
	}

	// Shared client must not close when a single operation context cancels or fails.
	opCtx, cancel := context.WithCancel(ctx)
	stopClose := closeOnContextDone(opCtx, first)
	cancel()
	stopClose()
	closeDatabase(first)

	if dialed[0].closeCount() != 0 {
		t.Fatalf(
			"shared OVSDB client closed %d times on operation cancel, want 0",
			dialed[0].closeCount(),
		)
	}

	// Changing the socket path closes the old client and dials the new socket.
	third, err := mod.acquireDatabase(ctx, "/run/ovs/db2.sock")
	if err != nil {
		t.Fatalf("third acquireDatabase: %v", err)
	}

	if len(dialed) != 2 || dialed[0].closeCount() != 1 || third.Client != dialed[1] {
		t.Fatalf("socket change dialed=%d firstClosed=%d", len(dialed), dialed[0].closeCount())
	}

	if !slices.Equal(sockets, []string{"/run/ovs/db1.sock", "/run/ovs/db2.sock"}) {
		t.Fatalf("dialed sockets = %v", sockets)
	}

	// Shutdown closes the active shared client cleanly.
	mod.closeModuleDatabase()
	if dialed[1].closeCount() != 1 {
		t.Fatalf("second OVSDB client closed %d times on shutdown, want 1", dialed[1].closeCount())
	}
}

func TestOVSDBBackoffDoublesAndResets(t *testing.T) {
	t.Parallel()

	policy := newOVSDBBackoff(100*time.Millisecond, 350*time.Millisecond)
	got := []time.Duration{
		policy.NextBackOff(),
		policy.NextBackOff(),
		policy.NextBackOff(),
		policy.NextBackOff(),
	}
	want := []time.Duration{
		100 * time.Millisecond,
		200 * time.Millisecond,
		350 * time.Millisecond,
		350 * time.Millisecond,
	}
	if !slices.Equal(got, want) {
		t.Fatalf("backoff sequence = %v, want %v", got, want)
	}

	policy.Reset()
	if afterReset := policy.NextBackOff(); afterReset != 100*time.Millisecond {
		t.Fatalf("after Reset NextBackOff = %v, want 100ms", afterReset)
	}
}

func TestSelectGroupCompilesWatchPortAndWatchGroup(t *testing.T) {
	t.Parallel()

	weight := uint16(10)
	watchedGroup := uint32(9)
	group := ovsconfig.Group{
		ID:              1,
		Type:            ovsconfig.GroupSelect,
		SelectionMethod: "hash",
		Buckets: []ovsconfig.Bucket{
			{
				ID:         1,
				Weight:     &weight,
				WatchPort:  "wan0",
				WatchGroup: &watchedGroup,
				Actions:    []ovsconfig.Action{{ID: 1, Output: "wan0"}},
			},
		},
	}

	compiled, err := compileGroups(
		t.Context(),
		[]ovsconfig.Group{group},
		map[string]uint32{"wan0": 3},
	)
	if err != nil {
		t.Fatalf("compileGroups rejected select group with watch properties: %v", err)
	}

	if len(compiled) != 1 || len(compiled[0].Buckets) != 1 {
		t.Fatalf("unexpected compiled groups: %+v", compiled)
	}

	props := compiled[0].Buckets[0].Properties
	if len(props) != 3 {
		t.Fatalf(
			"bucket properties count = %d, want 3 (weight, watch-port, watch-group)",
			len(props),
		)
	}

	var sawWeight, sawWatchPort, sawWatchGroup bool

	for _, prop := range props {
		wire, marshalErr := prop.MarshalBinary()
		if marshalErr != nil {
			t.Fatalf("marshal bucket property: %v", marshalErr)
		}

		switch binary.BigEndian.Uint16(wire[:2]) {
		case openflow15.GBPT_WEIGHT:
			sawWeight = binary.BigEndian.Uint16(wire[4:6]) == weight
		case openflow15.GBPT_WATCH_PORT:
			sawWatchPort = binary.BigEndian.Uint32(wire[4:8]) == 3
		case openflow15.GBPT_WATCH_GROUP:
			sawWatchGroup = binary.BigEndian.Uint32(wire[4:8]) == (groupNamespace | watchedGroup)
		}
	}

	if !sawWeight || !sawWatchPort || !sawWatchGroup {
		t.Fatalf(
			"compiled select bucket properties weight=%t watchPort=%t watchGroup=%t",
			sawWeight,
			sawWatchPort,
			sawWatchGroup,
		)
	}

	if errors.Is(err, errNonFastFailoverWatch) {
		t.Fatal("unexpected watch error")
	}
}

func TestFlowChangesUsesAddWhenCookieChanges(t *testing.T) {
	t.Parallel()

	numbers := map[string]uint32{"wan0": 1, "sf0": 9}
	before := ovsconfig.Flow{
		Name:     "isp-host-out",
		Table:    0,
		Priority: 100,
		Match:    &ovsconfig.Match{InPort: "sf0"},
		Actions:  []ovsconfig.Action{{ID: 1, Output: "wan0"}},
	}
	after := ovsconfig.Flow{
		Name:     "isp-a-host-out",
		Table:    0,
		Priority: 100,
		Match:    &ovsconfig.Match{InPort: "sf0"},
		Actions: []ovsconfig.Action{
			{ID: 1, PushVLAN: &ovsconfig.PushVLAN{VLANID: 101}},
			{ID: 2, Output: "wan0"},
		},
	}

	installedFlows, err := compileFlows(t.Context(), []ovsconfig.Flow{before}, numbers)
	if err != nil {
		t.Fatalf("compileFlows(before): %v", err)
	}

	desiredFlows, err := compileFlows(t.Context(), []ovsconfig.Flow{after}, numbers)
	if err != nil {
		t.Fatalf("compileFlows(after): %v", err)
	}

	key, err := ruleKey(
		installedFlows[0].Cookie,
		installedFlows[0].TableId,
		installedFlows[0].Priority,
		installedFlows[0].Match,
		installedFlows[0].Instructions,
	)
	if err != nil {
		t.Fatalf("ruleKey: %v", err)
	}

	current := map[flowIdentity]flowContents{key.Identity(): key.Contents()}
	changes, err := flowChanges(current, desiredFlows)
	if err != nil {
		t.Fatalf("flowChanges: %v", err)
	}

	if len(changes) != 1 {
		t.Fatalf("len(changes) = %d, want 1", len(changes))
	}

	if changes[0].Command != openflow15.FC_ADD {
		t.Fatalf(
			"renamed flow command = %d, want FC_ADD (%d)",
			changes[0].Command,
			openflow15.FC_ADD,
		)
	}

	if changes[0].Cookie != after.Cookie() {
		t.Fatalf("renamed flow cookie = %#x, want %#x", changes[0].Cookie, after.Cookie())
	}
}
