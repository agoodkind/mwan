//go:build linux && cgo

package ovs

// The OpenFlow compiler resolves port names and encodes group properties.
// Cases check that a select group sends weights 3 and 1 with port numbers
// 5 and 9, and that an all group can compile without a selection policy. These
// checks inspect the encoded message.

import (
	"bytes"
	"encoding/binary"
	"errors"
	"testing"

	"antrea.io/libOpenflow/openflow15"
	"goodkind.io/mwan/gateway/internal/ovsconfig"
)

func TestGroupRejectsInvalidBuckets(t *testing.T) {
	cases := []struct {
		name   string
		change func(*ovsconfig.Group)
		want   error
	}{
		{"invalid ID", func(group *ovsconfig.Group) { group.ID = 0 }, errGroupID},
		{
			"missing port",
			func(group *ovsconfig.Group) { group.Buckets[0].Actions[0].Argument = "absent" },
			errExpression,
		},
		{"missing type", func(group *ovsconfig.Group) { group.Type = "" }, errGroupType},
		{
			"reserved bucket ID",
			func(group *ovsconfig.Group) { group.Buckets[0].ID = maxBucketID + 1 },
			errBucketID,
		},
		{
			"weight on non-select group",
			func(group *ovsconfig.Group) {
				group.Type = ovsconfig.GroupAll
				group.SelectionMethod = ""
			},
			errNonSelectWeight,
		},
		{
			"fast-failover without watch",
			makeFastFailover,
			errFastFailoverWatch,
		},
		{
			"watch-port on select group",
			func(group *ovsconfig.Group) { group.Buckets[0].WatchPort = "wan0" },
			errNonFastFailoverWatch,
		},
		{
			"watch-group on select group",
			func(group *ovsconfig.Group) {
				watched := uint32(9)
				group.Buckets[0].WatchGroup = &watched
			},
			errNonFastFailoverWatch,
		},
		{
			"unknown watch-port",
			func(group *ovsconfig.Group) {
				makeFastFailover(group)
				group.Buckets[0].WatchPort = "absent"
				group.Buckets[1].WatchPort = "wan1"
			},
			errUnknownWatchPort,
		},
		{
			"watch-group references own group",
			func(group *ovsconfig.Group) {
				makeFastFailover(group)

				self := group.ID
				group.Buckets[0].WatchGroup = &self
				group.Buckets[1].WatchPort = "wan1"
			},
			errWatchGroupSelf,
		},
		{
			"invalid watch-group ID",
			func(group *ovsconfig.Group) {
				makeFastFailover(group)

				zero := uint32(0)
				group.Buckets[0].WatchGroup = &zero
				group.Buckets[1].WatchPort = "wan1"
			},
			errGroupID,
		},
	}
	for _, test := range cases {
		t.Run(
			test.name,
			func(t *testing.T) {
				group := testWeightedGroup()
				test.change(&group)
				_, err := compileGroups(
					t.Context(),
					[]ovsconfig.Group{group},
					map[string]uint32{"wan0": 1, "wan1": 2},
				)
				if !errors.Is(err, test.want) {
					t.Fatalf("compileGroups error = %v, want %v", err, test.want)
				}
			},
		)
	}
}

func TestGroupSerializesWeightedOutputs(t *testing.T) {
	groups, err := compileGroups(
		t.Context(),
		[]ovsconfig.Group{testWeightedGroup()},
		map[string]uint32{"wan0": 5, "wan1": 9},
	)
	if err != nil {
		t.Fatal(err)
	}

	data, err := groups[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	const groupHeaderSize = 24
	if data[10] != openflow15.GT_SELECT ||
		binary.BigEndian.Uint32(data[12:16]) != groupNamespace|7 {
		t.Fatalf("unexpected group header: %x", data[:groupHeaderSize])
	}

	offset := groupHeaderSize

	for index, weight := range []uint16{3, 1} {
		bucket := openflow15.NewBucket(0)
		if err := bucket.UnmarshalBinary(data[offset:]); err != nil {
			t.Fatal(err)
		}

		property, ok := bucket.Properties[0].(*openflow15.GroupBucketPropWeight)
		if !ok || property.Weight != weight {
			t.Fatalf("bucket %d has incorrect weight: %+v", index, property)
		}

		output, ok := bucket.Actions[0].(*openflow15.ActionOutput)
		if !ok || output.Port != []uint32{5, 9}[index] {
			t.Fatalf("bucket %d has incorrect output: %+v", index, output)
		}

		offset += int(bucket.Length)
	}

	method := openflow15.NewNTRSelectionMethod(openflow15.NTR_HASH, 0)
	if err := method.UnmarshalBinary(data[offset:]); err != nil {
		t.Fatal(err)
	}

	if string(bytes.TrimRight(method.SelectionMethod[:], "\x00")) != string(
		openflow15.NTR_DP_HASH,
	) {
		t.Fatalf("selection method = %q", method.SelectionMethod)
	}
}

func testWeightedGroup() ovsconfig.Group {
	first, second := uint16(3), uint16(1)

	return ovsconfig.Group{
		ID:                 7,
		Type:               "select",
		SelectionMethod:    "dp_hash",
		SelectionParameter: 0,
		Buckets: []ovsconfig.Bucket{
			{
				ID:         1,
				Weight:     &first,
				WatchPort:  "",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan0"}},
			},
			{
				ID:         2,
				Weight:     &second,
				WatchPort:  "",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan1"}},
			},
		},
	}
}

func makeFastFailover(group *ovsconfig.Group) {
	group.Type = ovsconfig.GroupFastFailover
	group.SelectionMethod = ""

	for index := range group.Buckets {
		group.Buckets[index].Weight = nil
	}
}

func TestGroupSerializesFastFailoverWatches(t *testing.T) {
	watchedGroup := uint32(3)
	group := ovsconfig.Group{
		ID:                 7,
		Type:               ovsconfig.GroupFastFailover,
		SelectionMethod:    "",
		SelectionParameter: 0,
		Buckets: []ovsconfig.Bucket{
			{
				ID:         1,
				Weight:     nil,
				WatchPort:  "wan0",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan0"}},
			},
			{
				ID:         2,
				Weight:     nil,
				WatchPort:  "LOCAL",
				WatchGroup: nil,
				Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan1"}},
			},
			{
				ID:         3,
				Weight:     nil,
				WatchPort:  "",
				WatchGroup: &watchedGroup,
				Actions:    []ovsconfig.Action{{Name: "output", Argument: "wan1"}},
			},
		},
	}

	groups, err := compileGroups(
		t.Context(),
		[]ovsconfig.Group{group},
		map[string]uint32{"wan0": 5, "wan1": 9},
	)
	if err != nil {
		t.Fatal(err)
	}

	data, err := groups[0].MarshalBinary()
	if err != nil {
		t.Fatal(err)
	}

	const groupHeaderSize = 24
	if data[10] != openflow15.GT_FF ||
		binary.BigEndian.Uint32(data[12:16]) != groupNamespace|7 {
		t.Fatalf("unexpected group header: %x", data[:groupHeaderSize])
	}

	offset := groupHeaderSize

	expectedPorts := []uint32{5, openflow15.P_LOCAL}
	for index, wantPort := range expectedPorts {
		bucket := openflow15.NewBucket(0)
		if err := bucket.UnmarshalBinary(data[offset:]); err != nil {
			t.Fatal(err)
		}

		property, ok := bucket.Properties[0].(*openflow15.GroupBucketPropWatch)
		if !ok || property.Header.Type != openflow15.GBPT_WATCH_PORT ||
			property.Watch != wantPort {
			t.Fatalf("bucket %d watch_port = %+v, want %d", index, property, wantPort)
		}

		offset += int(bucket.Length)
	}

	third := openflow15.NewBucket(0)
	if err := third.UnmarshalBinary(data[offset:]); err != nil {
		t.Fatal(err)
	}

	groupProp, ok := third.Properties[0].(*openflow15.GroupBucketPropWatch)
	if !ok || groupProp.Header.Type != openflow15.GBPT_WATCH_GROUP ||
		groupProp.Watch != groupNamespace|watchedGroup {
		t.Fatalf("bucket 2 watch_group = %+v, want %#x", groupProp, groupNamespace|watchedGroup)
	}
}

func TestGroupDoesNotAddSelectionPolicy(t *testing.T) {
	group := testWeightedGroup()
	group.Type = "all"

	group.SelectionMethod = ""
	for index := range group.Buckets {
		group.Buckets[index].Weight = nil
	}

	compiled, err := compileGroup(t.Context(), group, map[string]uint32{"wan0": 5, "wan1": 9})
	if err != nil {
		t.Fatal(err)
	}

	if compiled.Type != openflow15.GT_ALL || len(compiled.Properties) != 0 {
		t.Fatalf("compiler changed configured group policy: %+v", compiled)
	}

	for _, bucket := range compiled.Buckets {
		if len(bucket.Properties) != 0 {
			t.Fatalf("compiler added bucket properties: %+v", bucket)
		}
	}
}
