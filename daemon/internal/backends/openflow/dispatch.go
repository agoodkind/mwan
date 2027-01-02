package openflow

// OpenFlow compilation reserves tables that foreign entries or configured
// rules already use or reference. A flow calls its translation helper before
// its configured actions. A group bucket uses a wrapper table in this order.
//
//   bucket resubmit -> translate prefix -> run original bucket actions

import (
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"maps"
	"slices"

	"antrea.io/libOpenflow/openflow15"
	"antrea.io/libOpenflow/util"

	"goodkind.io/mwan/core/ovs"
	"goodkind.io/mwan/core/ovsconfig"
	"goodkind.io/mwan/daemon/internal/dataplane/packettrap"
)

var errCurrentTable = errors.New(
	"a connection bucket requires an explicit table number for resubmit",
)

func reserveInstructions(compiler *nptCompiler, data []byte, bucket bool) (bucketProgram, error) {
	var refs [256]byte
	ordered, err := compiler.parser.InspectActions(data, bucket, &refs)
	if err != nil {
		slog.Error("Inspecting instruction actions failed", "bucket", bucket, "err", err)

		return bucketProgram{}, fmt.Errorf("inspect actions: %w", err)
	}

	for table, seen := range refs {
		if seen != 0 {
			compiler.used[table] = true
		}
	}

	return ordered, nil
}

func prependActionText(
	parser ovs.FlowParser,
	flow *openflow15.FlowMod,
	actionText string,
) error {
	encoded, err := ovs.MarshalTextFields(parser, ovs.InstructionExpression, actionText, nil)
	if err != nil {
		return fmt.Errorf("marshal instruction text: %w", err)
	}

	if len(encoded) != 1 || len(encoded[0]) < instructionSize ||
		binary.BigEndian.Uint16(encoded[0]) != openflow15.InstrType_APPLY_ACTIONS {
		return errEncodedInstruction
	}

	call := encoded[0][instructionSize:]
	if int(flow.Len())+len(call)+8 > maxFlowSize {
		return errFlowSize
	}

	for index, instruction := range flow.Instructions {
		data, err := instruction.MarshalBinary()
		if err != nil {
			slog.Error("OpenFlow instruction encoding failed", "err", err)

			return fmt.Errorf("encode connection instructions: %w", err)
		}

		if binary.BigEndian.Uint16(data) == openflow15.InstrType_APPLY_ACTIONS {
			flow.Instructions[index], err = applyWire(append(call, data[instructionSize:]...))

			return err
		}
	}

	instruction, err := applyWire(call)
	if err != nil {
		return err
	}

	flow.Instructions = slices.Insert(flow.Instructions, 0, openflow15.Instruction(instruction))

	return nil
}

func prependCall(parser ovs.FlowParser, flow *openflow15.FlowMod, table uint8) error {
	return prependActionText(parser, flow, fmt.Sprintf("resubmit(,%d)", table))
}

func prependTrapCall(
	parser ovs.FlowParser,
	flow *openflow15.FlowMod,
	table uint8,
	vlanID uint16,
) error {
	return prependActionText(
		parser,
		flow,
		fmt.Sprintf(
			"push:NXM_NX_REG4[],load:%d->NXM_NX_REG4[],resubmit(,%d),pop:NXM_NX_REG4[]",
			vlanID,
			table,
		),
	)
}

func prepareNPT(
	parser ovs.FlowParser,
	configured []*openflow15.FlowMod,
	configuredBuckets [][]openflow15.Bucket,
	installed installedEntries,
) (*nptCompiler, error) {
	compiler := new(nptCompiler)
	compiler.parser = parser
	compiler.groups = maps.Clone(installed.dependencies)
	if compiler.groups == nil {
		compiler.groups = make(map[uint32][]bucketProgram)
	}

	for table, reserved := range installed.references {
		compiler.used[table] = reserved != 0
	}

	for identity, entry := range installed.flows {
		if entry.cookie&mwanFlowMask == mwanFlowCookie {
			continue
		}

		compiler.used[identity.table] = true
		if _, err := reserveInstructions(compiler, []byte(entry.instructions), false); err != nil {
			return nil, err
		}
	}

	for _, flow := range configured {
		compiler.used[flow.TableId] = true
		encoded, err := actionBytes(flow.Instructions)
		if err != nil {
			return nil, err
		}

		if _, err = reserveInstructions(compiler, encoded, false); err != nil {
			return nil, err
		}
	}

	for _, buckets := range configuredBuckets {
		for _, bucket := range buckets {
			data, err := actionBytes(bucket.Actions)
			if err != nil {
				return nil, err
			}

			if _, err = reserveInstructions(compiler, data, true); err != nil {
				return nil, err
			}
		}
	}

	return compiler, nil
}

func compileNPT(
	parser ovs.FlowParser,
	cfg *ovsconfig.OpenFlowConfig,
	installed installedEntries,
	configured []*openflow15.FlowMod,
	configuredBuckets [][]openflow15.Bucket,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	traps []packettrap.Trap,
	portNumbers map[string]uint32,
) ([]*openflow15.FlowMod, error) {
	referenced := referencedMappings(cfg)
	if len(referenced) == 0 {
		return flows, nil
	}

	compiler, err := prepareNPT(parser, configured, configuredBuckets, installed)
	if err != nil {
		return nil, err
	}

	ordered, err := compiler.bucketActions(groups)
	if err != nil {
		return nil, err
	}

	trapsByConn := make(map[string]packettrap.Trap, len(traps))
	for _, trap := range traps {
		trapsByConn[trap.Connection] = trap
	}

	entries := make(map[string]uint8)

	for _, name := range slices.Sorted(maps.Keys(referenced)) {
		var trapPtr *packettrap.Trap
		if trap, ok := trapsByConn[name]; ok {
			trapCopy := trap
			trapPtr = &trapCopy
		}

		entry, err := compiler.mapping(cfg.Mappings[name], trapPtr, portNumbers)
		if err != nil {
			slog.Error("Connection translation compilation failed", "connection", name, "err", err)

			return nil, fmt.Errorf("compile connection %q translation: %w", name, err)
		}

		entries[name] = entry
	}

	byCookie := make(map[uint64]string)

	for _, rule := range cfg.Flows {
		if _, ok := entries[rule.Connection]; ok {
			byCookie[rule.Cookie()] = rule.Connection
		}
	}

	for _, flow := range flows {
		conn, ok := byCookie[flow.Cookie]
		if !ok {
			continue
		}

		table := entries[conn]
		if trap, hasTrap := trapsByConn[conn]; hasTrap {
			origInstructions := slices.Clone(flow.Instructions)
			vlanID := compiler.allocateTrapVLAN()
			if err := prependTrapCall(parser, flow, table, vlanID); err != nil {
				return nil, err
			}

			if err := compiler.addTrapReturns(
				trap,
				portNumbers,
				vlanID,
				origInstructions,
			); err != nil {
				return nil, err
			}

			continue
		}

		if err := prependCall(parser, flow, table); err != nil {
			return nil, err
		}
	}

	if err := compiler.attachBuckets(
		cfg,
		groups,
		ordered,
		entries,
		trapsByConn,
		portNumbers,
	); err != nil {
		return nil, err
	}

	return append(flows, compiler.helpers...), nil
}

type bucketKey struct{ group, bucket int }

func (compiler *nptCompiler) bucketActions(
	groups []*openflow15.GroupMod,
) (map[bucketKey]bucketProgram, error) {
	ordered := make(map[bucketKey]bucketProgram)

	for groupIndex, group := range groups {
		for bucketIndex, bucket := range group.Buckets {
			data, err := actionBytes(bucket.Actions)
			if err != nil {
				return nil, err
			}

			actions, err := reserveInstructions(compiler, data, true)
			if err != nil {
				return nil, err
			}

			ordered[bucketKey{groupIndex, bucketIndex}] = actions
			compiler.groups[group.GroupId] = append(compiler.groups[group.GroupId], actions)
		}
	}

	return ordered, nil
}

func referencedMappings(cfg *ovsconfig.OpenFlowConfig) map[string]bool {
	referenced := make(map[string]bool)

	for _, rule := range cfg.Flows {
		if _, exists := cfg.Mappings[rule.Connection]; exists {
			referenced[rule.Connection] = true
		}
	}

	for _, group := range cfg.Groups {
		for _, bucket := range group.Buckets {
			if _, exists := cfg.Mappings[bucket.Connection]; exists {
				referenced[bucket.Connection] = true
			}
		}
	}

	return referenced
}

func (compiler *nptCompiler) attachBuckets(
	cfg *ovsconfig.OpenFlowConfig,
	groups []*openflow15.GroupMod,
	ordered map[bucketKey]bucketProgram,
	entries map[string]uint8,
	trapsByConn map[string]packettrap.Trap,
	portNumbers map[string]uint32,
) error {
	for groupIndex, group := range groups {
		for bucketIndex := range group.Buckets {
			conn := cfg.Groups[groupIndex].Buckets[bucketIndex].Connection
			table, ok := entries[conn]
			if !ok {
				continue
			}

			var trapPtr *packettrap.Trap
			if trap, hasTrap := trapsByConn[conn]; hasTrap {
				trapCopy := trap
				trapPtr = &trapCopy
			}

			err := compiler.rewriteConnectionBucket(
				group.GroupId,
				&group.Buckets[bucketIndex],
				ordered[bucketKey{groupIndex, bucketIndex}],
				table,
				trapPtr,
				portNumbers,
			)
			if err != nil {
				return err
			}
		}

		if err := updateGroupWireSize(group); err != nil {
			return err
		}
	}

	return nil
}

func (compiler *nptCompiler) rewriteConnectionBucket(
	groupID uint32,
	bucket *openflow15.Bucket,
	program bucketProgram,
	table uint8,
	trap *packettrap.Trap,
	portNumbers map[string]uint32,
) error {
	wrapper, err := compiler.table()
	if err != nil {
		return err
	}

	if programNeedsCaller(program, compiler.groups, make(map[uint32]bool)) {
		slog.Error(
			"Ambiguous bucket resubmit",
			"group",
			groupID,
			"bucket",
			bucket.BucketId,
			"err",
			errCurrentTable,
		)

		return fmt.Errorf("group %d bucket %d: %w", groupID, bucket.BucketId, errCurrentTable)
	}

	flow := openflow15.NewFlowMod()
	flow.TableId = wrapper
	flow.Cookie = mwanFlowCookie

	if len(program.Actions) != 0 {
		apply, err := applyWire(program.Actions)
		if err != nil {
			return err
		}

		if int(flow.Len())+len(apply.Bytes()) > maxFlowSize {
			return errFlowSize
		}

		flow.AddInstruction(apply)
	}

	if trap != nil {
		origInstructions := slices.Clone(flow.Instructions)
		vlanID := compiler.allocateTrapVLAN()
		if err := prependTrapCall(compiler.parser, flow, table, vlanID); err != nil {
			return err
		}

		if err := compiler.addTrapReturns(
			*trap,
			portNumbers,
			vlanID,
			origInstructions,
		); err != nil {
			return err
		}
	} else if err := prependCall(compiler.parser, flow, table); err != nil {
		return err
	}

	compiler.helpers = append(compiler.helpers, flow)

	call, err := compiler.parser.MarshalText(
		ovs.BucketExpression,
		fmt.Sprintf("resubmit(,%d)", wrapper),
		nil,
	)
	if err != nil {
		return fmt.Errorf("marshal resubmit action: %w", err)
	}

	action := wireAction{
		Buffer: util.NewBuffer(call),
		header: openflow15.ActionHeader{
			Type:   binary.BigEndian.Uint16(call),
			Length: binary.BigEndian.Uint16(call[2:]),
		},
	}
	bucket.Actions = nil
	bucket.ActionArrayLen = 0
	bucket.AddAction(action)

	return nil
}

func updateGroupWireSize(group *openflow15.GroupMod) error {
	const groupFixedBodySize = 16
	headerAndProps := int(group.Header.Len()) + groupFixedBodySize

	for _, property := range group.Properties {
		headerAndProps += int(property.Len())
	}

	if headerAndProps > maxFlowSize {
		return errFlowSize
	}

	var bucketBytes uint16

	for index := range group.Buckets {
		length := group.Buckets[index].Len()
		if headerAndProps+int(bucketBytes)+int(length) > maxFlowSize {
			return errFlowSize
		}

		bucketBytes += length
	}

	group.BucketArrayLen = bucketBytes

	return nil
}
