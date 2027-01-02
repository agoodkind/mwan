package openflow

// OpenFlow readback gives the installer the current flows and groups for
// comparison. A configured rule conflicts with an installed rule when the
// table, priority, and match agree but another application owns the cookie.

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"net"
	"slices"
	"strings"

	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"

	"goodkind.io/mwan/core/ovs"
)

const (
	multipartHeaderLength   = 16
	flowDescriptionLength   = 24
	groupDescriptionLength  = 16
	bucketHeaderLength      = 8
	propertyHeaderLength    = 4
	flowDescriptionTable    = 4
	flowDescriptionPriority = 6
	flowDescriptionCookie   = 16
)

var errFlowDescription = errors.New("invalid OpenFlow multipart description")

var errForeignFlow = errors.New(
	"configured OpenFlow rule conflicts with a rule owned by another application",
)

type flowIdentity struct {
	table    uint8
	priority uint16
	match    string
}

type flowContents struct {
	cookie       uint64
	instructions string
	rawMatch     string
}

func (c flowContents) equal(other flowContents) bool {
	return c.cookie == other.cookie && c.instructions == other.instructions
}

type flowKey struct {
	identity flowIdentity
	contents flowContents
}

type installedGroup struct {
	key        string
	buckets    map[uint32]bool
	bucketWire map[uint32][]byte
	bucketPos  map[uint32]int
}

type installedEntries struct {
	watch          *tableWatch
	managedOnly    bool
	dependencies   map[uint32][]bucketProgram
	references     [256]byte
	flows          map[flowIdentity]flowContents
	groups         map[uint32]installedGroup
	omitted        []ovs.OmittedRule
	preservedFlows map[flowIdentity]bool
}

// InstalledEntries tracks the flows, groups, references, and omitted rules
// observed on an OpenFlow switch before compilation and installation.
type InstalledEntries = installedEntries

func readGroups(
	ctx context.Context,
	parser ovs.FlowParser,
	conn net.Conn,
	translations *installedEntries,
) (map[uint32]installedGroup, error) {
	current := make(map[uint32]installedGroup)
	filter := openflow15.NewGroupMultipartRequest(openflow15.OFPG_ALL)
	err := readDescriptions(
		ctx,
		conn,
		openflow15.MultipartType_GroupDesc,
		filter,
		groupDescriptionLength,
		func(record []byte) error {
			groupID := binary.BigEndian.Uint32(record[4:8])
			if groupID&groupMask == groupNamespace {
				buckets := make(map[uint32]bool)
				bucketWire := make(map[uint32][]byte)
				bucketPos := make(map[uint32]int)
				key, err := groupDescriptionKey(record, buckets, bucketWire, bucketPos)
				if err != nil {
					return err
				}

				current[groupID] = installedGroup{
					key:        key,
					buckets:    buckets,
					bucketWire: bucketWire,
					bucketPos:  bucketPos,
				}
			} else if translations != nil {
				return inspectGroupTables(parser, record, translations, groupID)
			}

			return nil
		},
	)

	return current, err
}

func groupChanges(
	current map[uint32]installedGroup,
	desired []*openflow15.GroupMod,
) ([]*openflow15.GroupMod, error) {
	remaining := maps.Clone(current)
	var changes []*openflow15.GroupMod

	for _, group := range desired {
		change := *group
		change.Command = openflow15.OFPGC_ADD
		existing, found := remaining[group.GroupId]
		delete(remaining, group.GroupId)
		if found {
			desc := openflow15.NewGroupDesc()
			desc.GroupId, desc.Type = group.GroupId, group.Type

			desc.Properties = group.Properties
			for _, bucket := range group.Buckets {
				desc.AddBucket(bucket)
			}

			wire, err := marshalComparison(desc)
			if err != nil {
				return nil, err
			}

			key, err := groupDescriptionKey(wire, nil, nil, nil)
			if err != nil {
				return nil, err
			}

			if existing.key == key {
				continue
			}

			change.Command = openflow15.OFPGC_MODIFY
		}

		changes = append(changes, &change)
	}

	for _, id := range slices.Sorted(maps.Keys(remaining)) {
		remove := openflow15.NewGroupMod()
		remove.Command = openflow15.OFPGC_DELETE
		remove.GroupId = id
		changes = append(changes, remove)
	}

	return changes, nil
}

func groupDescriptionKey(
	record []byte,
	bucketIDs map[uint32]bool,
	bucketWire map[uint32][]byte,
	bucketPos map[uint32]int,
) (string, error) {
	if len(record) < groupDescriptionLength || len(record) != int(binary.BigEndian.Uint16(record)) {
		return "", errFlowDescription
	}

	end := groupDescriptionLength + int(binary.BigEndian.Uint16(record[8:]))
	if end > len(record) {
		return "", errFlowDescription
	}

	key := slices.Clone(record[:groupDescriptionLength])
	var removedTotal uint16

	buckets := record[groupDescriptionLength:end]
	for pos := 0; len(buckets) > 0; pos++ {
		if len(buckets) < bucketHeaderLength {
			return "", errFlowDescription
		}

		size := int(binary.BigEndian.Uint16(buckets))
		actionsEnd := bucketHeaderLength + int(binary.BigEndian.Uint16(buckets[2:]))
		if actionsEnd > size || size > len(buckets) {
			return "", errFlowDescription
		}

		bucketID := binary.BigEndian.Uint32(buckets[4:8])
		if bucketIDs != nil {
			bucketIDs[bucketID] = true
		}

		if bucketWire != nil {
			bucketWire[bucketID] = slices.Clone(buckets[:size])
		}

		if bucketPos != nil {
			bucketPos[bucketID] = pos
		}

		start := len(key)
		key = append(key, buckets[:actionsEnd]...)
		properties, removed, err := bucketPropertyKeys(record[2], buckets[actionsEnd:size])
		if err != nil {
			return "", err
		}

		for _, property := range properties {
			key = append(key, property...)
		}

		removedTotal += removed
		binary.BigEndian.PutUint16(key[start:], binary.BigEndian.Uint16(buckets)-removed)
		buckets = buckets[size:]
	}

	binary.BigEndian.PutUint16(key[8:], binary.BigEndian.Uint16(record[8:])-removedTotal)
	key = append(key, record[end:]...)
	binary.BigEndian.PutUint16(key, binary.BigEndian.Uint16(record)-removedTotal)

	return string(key), nil
}

func bucketPropertyKeys(groupType uint8, wire []byte) ([]string, uint16, error) {
	var properties []string
	var removed uint16

	for len(wire) > 0 {
		if len(wire) < propertyHeaderLength {
			return nil, 0, errFlowDescription
		}

		size := int(binary.BigEndian.Uint16(wire[2:]))
		padded := (size + wireAlignment - 1) &^ (wireAlignment - 1)
		if size < propertyHeaderLength || padded > len(wire) {
			return nil, 0, errFlowDescription
		}

		if defaultBucketProperty(groupType, wire[:size]) {
			removed += wireAlignment
		} else {
			properties = append(properties, string(wire[:padded]))
		}

		wire = wire[padded:]
	}

	slices.Sort(properties)

	return properties, removed, nil
}

// OVS emits SELECT weight 1 and omits unrestricted port and group watches.
func defaultBucketProperty(groupType uint8, property []byte) bool {
	if len(property) != wireAlignment {
		return false
	}

	switch binary.BigEndian.Uint16(property) {
	case openflow15.GBPT_WEIGHT:
		weight := binary.BigEndian.Uint16(property[4:])
		if groupType == openflow15.GT_SELECT {
			return weight == 1
		}

		return weight == 0
	case openflow15.GBPT_WATCH_PORT:
		return binary.BigEndian.Uint32(property[4:]) == openflow15.P_ANY
	case openflow15.GBPT_WATCH_GROUP:
		return binary.BigEndian.Uint32(property[4:]) == openflow15.OFPG_ANY
	}

	return false
}

func readManagedFlows(ctx context.Context, conn net.Conn) (map[flowIdentity]flowContents, error) {
	filter := openflow15.NewFlowStatsRequest()
	filter.TableId = openflow15.OFPTT_ALL
	filter.Cookie = mwanFlowCookie
	filter.CookieMask = mwanFlowMask

	current := make(map[flowIdentity]flowContents)
	err := readDescriptions(
		ctx,
		conn,
		openflow15.MultipartType_FlowDesc,
		filter,
		flowDescriptionLength,
		func(record []byte) error {
			key, err := readFlowKey(record)
			if err != nil {
				return err
			}

			current[key.identity] = key.contents

			return nil
		},
	)

	return current, err
}

func rulesMatch(
	parser ovs.FlowParser,
	current map[flowIdentity]flowContents,
	wanted []*openflow15.FlowMod,
) (bool, error) {
	changes, err := flowChanges(parser, current, wanted)
	if err != nil {
		return false, err
	}

	return len(changes) == 0, nil
}

func decodeInstalledBucket(raw []byte) (openflow15.Bucket, []byte, error) {
	var empty openflow15.Bucket

	if len(raw) < bucketHeaderLength {
		return empty, nil, errFlowDescription
	}

	size := int(binary.BigEndian.Uint16(raw))
	actionsEnd := bucketHeaderLength + int(binary.BigEndian.Uint16(raw[2:]))
	if actionsEnd > size || size > len(raw) {
		return empty, nil, errFlowDescription
	}

	bucketID := binary.BigEndian.Uint32(raw[4:8])
	bucket := openflow15.NewBucket(bucketID)
	actionBytes := slices.Clone(raw[bucketHeaderLength:actionsEnd])

	remainingActions := actionBytes
	for len(remainingActions) > 0 {
		if len(remainingActions) < instructionSize {
			return empty, nil, errFlowDescription
		}

		actionLen := int(binary.BigEndian.Uint16(remainingActions[2:4]))
		if actionLen < instructionSize || actionLen > len(remainingActions) ||
			actionLen%wireAlignment != 0 {
			return empty, nil, errFlowDescription
		}

		chunk := slices.Clone(remainingActions[:actionLen])
		bucket.AddAction(wireAction{
			Buffer: util.NewBuffer(chunk),
			header: openflow15.ActionHeader{
				Type:   binary.BigEndian.Uint16(chunk),
				Length: binary.BigEndian.Uint16(chunk[2:4]),
			},
		})
		remainingActions = remainingActions[actionLen:]
	}

	props := raw[actionsEnd:size]
	for len(props) > 0 {
		if len(props) < propertyHeaderLength {
			return empty, nil, errFlowDescription
		}

		propSize := int(binary.BigEndian.Uint16(props[2:]))
		padded := (propSize + wireAlignment - 1) &^ (wireAlignment - 1)
		if propSize < propertyHeaderLength || padded > len(props) {
			return empty, nil, errFlowDescription
		}

		if padded >= wireAlignment {
			switch binary.BigEndian.Uint16(props) {
			case openflow15.GBPT_WEIGHT:
				bucket.AddProperty(
					openflow15.NewGroupBucketPropWeight(binary.BigEndian.Uint16(props[4:])),
				)
			case openflow15.GBPT_WATCH_PORT:
				bucket.AddProperty(
					openflow15.NewGroupBucketPropWatchPort(binary.BigEndian.Uint32(props[4:])),
				)
			case openflow15.GBPT_WATCH_GROUP:
				bucket.AddProperty(
					openflow15.NewGroupBucketPropWatchGroup(binary.BigEndian.Uint32(props[4:])),
				)
			}
		}

		props = props[padded:]
	}

	return *bucket, actionBytes, nil
}

func flowChanges(
	parser ovs.FlowParser,
	current map[flowIdentity]flowContents,
	wanted []*openflow15.FlowMod,
) ([]*openflow15.FlowMod, error) {
	return flowChangesWithPreserved(parser, current, wanted, nil)
}

func flowChangesWithPreserved(
	parser ovs.FlowParser,
	current map[flowIdentity]flowContents,
	wanted []*openflow15.FlowMod,
	preserved map[flowIdentity]bool,
) ([]*openflow15.FlowMod, error) {
	remaining := make(map[flowIdentity]flowContents, len(current))
	for id, entry := range current {
		if entry.cookie&mwanFlowMask == mwanFlowCookie && !preserved[id] {
			remaining[id] = entry
		}
	}

	var (
		changes        []*openflow15.FlowMod
		flushedLearned map[ovs.DeleteLearnedTarget]bool
	)

	for _, flow := range wanted {
		key, err := ruleKey(flow.Cookie, flow.TableId, flow.Priority, flow.Match, flow.Instructions)
		if err != nil {
			return nil, err
		}

		installed, found := current[key.identity]
		if found && installed.cookie&mwanFlowMask != mwanFlowCookie {
			return nil, errForeignFlow
		}

		delete(remaining, key.identity)

		if found {
			if installed.equal(key.contents) {
				continue
			}

			changes, flushedLearned = appendDeleteLearnedRemovals(
				parser,
				changes,
				flushedLearned,
				installed.instructions,
			)

			change := *flow
			if installed.cookie != key.contents.cookie {
				// OpenFlow 1.5 OFPFC_MODIFY_STRICT preserves the existing flow
				// cookie. Send OFPFC_ADD inside the atomic bundle so a renamed
				// rule with the same table, priority, and match receives its
				// new rule cookie.
				change.Command = openflow15.FC_ADD
			} else {
				change.Command = openflow15.FC_MODIFY_STRICT
				change.CookieMask = 0
				change.OutPort = openflow15.P_ANY
				change.OutGroup = openflow15.OFPG_ANY
			}

			changes = append(changes, &change)

			continue
		}

		change := *flow
		change.Command = openflow15.FC_ADD
		changes = append(changes, &change)
	}

	if len(remaining) == 0 {
		return changes, nil
	}

	removed, err := removedFlowMods(remaining)
	if err != nil {
		return nil, err
	}

	return append(changes, removed...), nil
}

// OVS tracks NX_LEARN_F_DELETE_LEARNED by reference count per (table_id,
// cookie). Modifying a learn flow in place keeps the refcount >= 1, so OVS
// retains stale learned flows unless we delete them in the same atomic bundle.
func appendDeleteLearnedRemovals(
	parser ovs.FlowParser,
	changes []*openflow15.FlowMod,
	flushed map[ovs.DeleteLearnedTarget]bool,
	instructions string,
) ([]*openflow15.FlowMod, map[ovs.DeleteLearnedTarget]bool) {
	targets, err := parser.ExtractDeleteLearned([]byte(instructions))
	if err != nil {
		// Unknown experimenter instructions cannot contain OVS NXAST_LEARN.
		return changes, flushed
	}

	for _, target := range targets {
		if flushed == nil {
			flushed = make(map[ovs.DeleteLearnedTarget]bool)
		}

		if flushed[target] {
			continue
		}

		flushed[target] = true
		removeLearned := openflow15.NewFlowMod()
		removeLearned.Command = openflow15.FC_DELETE
		removeLearned.TableId = target.TableID
		removeLearned.Cookie = target.Cookie
		removeLearned.CookieMask = ^uint64(0)
		removeLearned.OutPort = openflow15.P_ANY
		removeLearned.OutGroup = openflow15.OFPG_ANY
		changes = append(changes, removeLearned)
	}

	return changes, flushed
}

func compareFlowIdentity(left, right flowIdentity) int {
	if left.table != right.table {
		if left.table < right.table {
			return -1
		}

		return 1
	}

	if left.priority != right.priority {
		if left.priority < right.priority {
			return -1
		}

		return 1
	}

	return strings.Compare(left.match, right.match)
}

func removedFlowMods(remaining map[flowIdentity]flowContents) ([]*openflow15.FlowMod, error) {
	removedIDs := make([]flowIdentity, 0, len(remaining))
	for identity := range remaining {
		removedIDs = append(removedIDs, identity)
	}

	slices.SortFunc(removedIDs, compareFlowIdentity)

	changes := make([]*openflow15.FlowMod, 0, len(removedIDs))
	for _, identity := range removedIDs {
		entry := remaining[identity]
		raw := entry.rawMatch
		if raw == "" {
			raw = identity.match
		}

		match, err := matchFromRawOXMs(raw)
		if err != nil {
			return nil, err
		}

		remove := openflow15.NewFlowMod()
		remove.Command = openflow15.FC_DELETE_STRICT
		remove.TableId = identity.table
		remove.Priority = identity.priority
		remove.Cookie = entry.cookie
		remove.CookieMask = ^uint64(0)
		remove.OutPort = openflow15.P_ANY
		remove.OutGroup = openflow15.OFPG_ANY
		remove.Match = match
		changes = append(changes, remove)
	}

	return changes, nil
}

func matchFromRawOXMs(raw string) (openflow15.Match, error) {
	match := *openflow15.NewMatch()
	data := []byte(raw)

	for len(data) != 0 {
		if len(data) < oxmHeaderSize {
			return match, errFlowDescription
		}

		length := oxmHeaderSize + int(data[oxmHeaderSize-1])
		if length > len(data) {
			return match, errFlowDescription
		}

		field, err := rawOXM(data[:length])
		if err != nil {
			return match, err
		}

		match.AddField(field)
		data = data[length:]
	}

	return match, nil
}

// FLOW_DESC uses a loose match and does not filter by priority.
func checkForeignFlowConflicts(
	ctx context.Context,
	conn net.Conn,
	current map[flowIdentity]flowContents,
	wanted []*openflow15.FlowMod,
) error {
	for _, flow := range wanted {
		key, err := ruleKey(flow.Cookie, flow.TableId, flow.Priority, flow.Match, flow.Instructions)
		if err != nil {
			return err
		}

		if installed, found := current[key.identity]; found && installed.equal(key.contents) {
			continue
		}

		filter := openflow15.NewFlowStatsRequest()
		filter.TableId = flow.TableId
		filter.Match = flow.Match
		if err := readDescriptions(
			ctx,
			conn,
			openflow15.MultipartType_FlowDesc,
			filter,
			flowDescriptionLength,
			func(record []byte) error {
				table := record[flowDescriptionTable]
				priority := binary.BigEndian.Uint16(record[flowDescriptionPriority:])
				cookie := binary.BigEndian.Uint64(record[flowDescriptionCookie:])
				if table != flow.TableId || priority != flow.Priority ||
					cookie&mwanFlowMask == mwanFlowCookie {
					return nil
				}

				installed, err := readFlowKey(record)
				if err != nil {
					return err
				}

				if installed.identity == key.identity {
					return errForeignFlow
				}

				return nil
			},
		); err != nil {
			return err
		}
	}

	return nil
}

// Preserve vendor instructions and actions that libOpenflow cannot decode.
func readDescriptions(
	ctx context.Context,
	conn net.Conn,
	kind uint16,
	filter util.Message,
	minimum int,
	visit func([]byte) error,
) error {
	request := new(openflow15.MultipartRequest)
	request.Header = openflow15.NewOfp15Header()
	request.Header.Type = openflow15.Type_MultiPartRequest
	request.Type = kind
	request.Body = []util.Message{filter}
	if err := sendOpenFlow(ctx, conn, request); err != nil {
		return err
	}

	for {
		frame, err := receiveOpenFlow(ctx, conn, openflow15.Type_MultiPartReply, request.Xid, nil)
		if err != nil {
			return err
		}

		if err := visitDescriptions(frame, kind, minimum, visit); err != nil {
			return err
		}

		if binary.BigEndian.Uint16(frame[flowHeaderLength+2:])&openflow15.OFPMPF_REPLY_MORE == 0 {
			return nil
		}
	}
}

func visitDescriptions(frame []byte, kind uint16, minimum int, visit func([]byte) error) error {
	if len(frame) < multipartHeaderLength ||
		binary.BigEndian.Uint16(frame[flowHeaderLength:]) != kind {
		return errFlowDescription
	}

	body := frame[multipartHeaderLength:]
	for len(body) > 0 {
		if len(body) < minimum {
			return errFlowDescription
		}

		size := int(binary.BigEndian.Uint16(body))
		if size < minimum || size > len(body) {
			return errFlowDescription
		}

		if err := visit(body[:size]); err != nil {
			return err
		}

		body = body[size:]
	}

	return nil
}

func readFlowKey(description []byte) (flowKey, error) {
	var empty flowKey

	match, tail, err := splitFlowFields(description[flowDescriptionLength:])
	if err != nil {
		return empty, err
	}

	_, instructions, err := splitFlowFields(tail)
	if err != nil {
		return empty, err
	}

	return decodedFlowKey(
		description[flowDescriptionTable],
		binary.BigEndian.Uint16(description[flowDescriptionPriority:]),
		binary.BigEndian.Uint64(description[flowDescriptionCookie:]),
		match,
		instructions,
	)
}

func decodedFlowKey(
	table uint8,
	priority uint16,
	cookie uint64,
	match []byte,
	instructions []byte,
) (flowKey, error) {
	var empty flowKey
	var fields []string
	rawMatch := string(match)

	for len(match) != 0 {
		if len(match) < oxmHeaderSize {
			return empty, errFlowDescription
		}

		length := oxmHeaderSize + int(match[oxmHeaderSize-1])
		if length > len(match) {
			return empty, errFlowDescription
		}

		fields = append(fields, string(match[:length]))
		match = match[length:]
	}

	slices.Sort(fields)

	return flowKey{
		identity: flowIdentity{
			table:    table,
			priority: priority,
			match:    strings.Join(fields, ""),
		},
		contents: flowContents{
			cookie:       cookie,
			instructions: string(instructions),
			rawMatch:     rawMatch,
		},
	}, nil
}

// OpenFlow pads match and statistics blocks to eight bytes.
func splitFlowFields(data []byte) ([]byte, []byte, error) {
	const headerLength = 4

	if len(data) < headerLength {
		return nil, nil, errFlowDescription
	}

	length := int(binary.BigEndian.Uint16(data[2:headerLength]))
	aligned := (length + wireAlignment - 1) &^ (wireAlignment - 1)
	if length < headerLength || aligned > len(data) {
		return nil, nil, errFlowDescription
	}

	return data[headerLength:length], data[aligned:], nil
}

func ruleKey(
	cookie uint64,
	table uint8,
	priority uint16,
	match openflow15.Match,
	instructions []openflow15.Instruction,
) (flowKey, error) {
	var empty flowKey

	fields := make([]string, 0, len(match.Fields))
	for _, field := range match.Fields {
		encoded, err := marshalComparison(&field)
		if err != nil {
			return empty, err
		}

		fields = append(fields, string(encoded))
	}

	slices.Sort(fields)

	var actions strings.Builder

	for _, instruction := range instructions {
		encoded, err := marshalComparison(instruction)
		if err != nil {
			return empty, err
		}

		actions.Write(encoded)
	}

	return flowKey{
		identity: flowIdentity{table: table, priority: priority, match: strings.Join(fields, "")},
		contents: flowContents{cookie: cookie, instructions: actions.String(), rawMatch: ""},
	}, nil
}

func marshalComparison(message util.Message) ([]byte, error) {
	encoded, err := message.MarshalBinary()
	if err != nil {
		slog.Error(
			"OpenFlow comparison encoding failed",
			"type",
			fmt.Sprintf("%T", message),
			"err",
			err,
		)

		return nil, fmt.Errorf("encode %T for OpenFlow comparison: %w", message, err)
	}

	return encoded, nil
}
