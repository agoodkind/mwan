package ovs

// The installer compares desired groups to switch descriptions. This case
// changes one group, creates another, retains a third, and removes obsolete
// groups in order of their IDs.

import (
	"slices"
	"testing"

	"antrea.io/libOpenflow/openflow15"
)

func TestGroupChangesPlan(t *testing.T) {
	current := make(map[uint32]installedGroup)

	for _, id := range []uint32{2, 3, 9, 4} {
		desc := openflow15.NewGroupDesc()
		desc.GroupId = groupNamespace | id
		desc.Type = openflow15.GT_ALL
		data, err := desc.MarshalBinary()
		if err != nil {
			t.Fatal(err)
		}

		key, err := groupDescriptionKey(data, nil)
		if err != nil {
			t.Fatal(err)
		}

		current[desc.GroupId] = installedGroup{key: key}
	}

	create := openflow15.NewGroupMod()
	create.GroupId = groupNamespace | 1
	create.Type = openflow15.GT_ALL
	modify := openflow15.NewGroupMod()
	modify.GroupId = groupNamespace | 2
	modify.Type = openflow15.GT_SELECT
	retain := openflow15.NewGroupMod()
	retain.GroupId = groupNamespace | 3
	retain.Type = openflow15.GT_ALL
	desired := []*openflow15.GroupMod{create, modify, retain}

	for _, group := range desired {
		group.Command = openflow15.OFPGC_DELETE
	}

	changed, err := groupChanges(current, desired)
	if err != nil {
		t.Fatal(err)
	}

	type change struct {
		id      uint32
		command uint16
	}

	var actual []change

	for _, group := range changed {
		actual = append(actual, change{group.GroupId, group.Command})
	}

	want := []change{
		{groupNamespace | 1, openflow15.OFPGC_ADD},
		{groupNamespace | 2, openflow15.OFPGC_MODIFY},
		{groupNamespace | 4, openflow15.OFPGC_DELETE},
		{groupNamespace | 9, openflow15.OFPGC_DELETE},
	}
	if !slices.Equal(actual, want) {
		t.Fatalf("group changes = %+v, want %+v", actual, want)
	}

	for _, group := range desired {
		if group.Command != openflow15.OFPGC_DELETE {
			t.Errorf("groupChanges modified the desired command for group %d", group.GroupId)
		}
	}
}
