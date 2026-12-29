package ovs

// Conntrack flush tracks NAT address bindings in mwan-owned OpenFlow rules
// and group buckets across bundle commits. When a NAT address disappears from
// desired rules (for example after a DHCP lease change), mwan commits the new
// bundle first and then sends targeted NXT_CT_FLUSH messages for the stale
// (zone, address) pairs followed by an OpenFlow barrier.
//
// Example:
//
//	wan-a lease moves 198.51.100.1 -> 198.51.100.2 in zone 10 ->
//	commit new rules, then flush (zone=10, reply-dst=198.51.100.1) and
//	(zone=10, orig-dst=198.51.100.1)

import (
	"bytes"
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"slices"

	"antrea.io/libOpenflow/openflow15"
)

const ctFlushXIDOffset = 4

var errCTFlushFailed = errors.New("OVS conntrack flush failed")

type ctNATBinding struct {
	zone    uint16
	isSNAT  bool
	addrMin netip.Addr
	addrMax netip.Addr
}

type ctFlushError struct {
	stale []ctNATBinding
	err   error
}

func (e *ctFlushError) Error() string {
	return fmt.Sprintf("%s: %v", errCTFlushFailed, e.err)
}

func (e *ctFlushError) Unwrap() error { return e.err }

func isCTFlushError(err error) bool {
	_, ok := errors.AsType[*ctFlushError](err)

	return ok
}

func normalizeCTNATBinding(binding ctNATBinding) ctNATBinding {
	binding.addrMin = binding.addrMin.Unmap()
	binding.addrMax = binding.addrMax.Unmap()
	if !binding.addrMax.IsValid() {
		binding.addrMax = binding.addrMin
	}

	if binding.addrMin.IsValid() && binding.addrMax.Compare(binding.addrMin) < 0 {
		binding.addrMin, binding.addrMax = binding.addrMax, binding.addrMin
	}

	return binding
}

type ctNATGroupKey struct {
	zone   uint16
	isSNAT bool
	is6    bool
}

type addrRange struct {
	min netip.Addr
	max netip.Addr
}

// staleCTNATBindings returns installed NAT bindings that are absent from the
// desired binding set, preserving address ranges and subtracting overlaps.
//
// Callstack: OVS > OpenFlow > [CT flush diff]
//
// Called by:
//
//	installOnSwitch (openflow.go)
//
// Calls:
//   - groupAndMergeCTNATRanges (ct_flush.go)
//   - subtractAddrRanges (ct_flush.go)
//
// What it does:
//  1. Groups installed and desired bindings by (zone, isSNAT, family) and
//     merges overlapping or adjacent address intervals.
//  2. Subtracts desired intervals from installed intervals so unchanged or
//     preserved NAT addresses are never flushed.
//  3. Returns stale bindings in deterministic sorted order.
//
// Example:
//
//	Installed [198.51.100.1..4] vs desired [198.51.100.1..2] returns
//	stale [198.51.100.3..4].
func staleCTNATBindings(installed, desired []ctNATBinding) []ctNATBinding {
	if len(installed) == 0 {
		return nil
	}

	installedGroups := groupAndMergeCTNATRanges(installed)
	desiredGroups := groupAndMergeCTNATRanges(desired)

	keys := make([]ctNATGroupKey, 0, len(installedGroups))
	for key := range installedGroups {
		keys = append(keys, key)
	}

	slices.SortFunc(keys, compareCTNATGroupKey)

	var stale []ctNATBinding

	for _, key := range keys {
		diff := subtractAddrRanges(installedGroups[key], desiredGroups[key])
		for _, span := range diff {
			stale = append(
				stale,
				ctNATBinding{
					zone:    key.zone,
					isSNAT:  key.isSNAT,
					addrMin: span.min,
					addrMax: span.max,
				},
			)
		}
	}

	return stale
}

func compareCTNATGroupKey(left, right ctNATGroupKey) int {
	if left.zone != right.zone {
		if left.zone < right.zone {
			return -1
		}

		return 1
	}

	if left.isSNAT != right.isSNAT {
		if left.isSNAT {
			return -1
		}

		return 1
	}

	if left.is6 != right.is6 {
		if !left.is6 {
			return -1
		}

		return 1
	}

	return 0
}

func groupAndMergeCTNATRanges(bindings []ctNATBinding) map[ctNATGroupKey][]addrRange {
	grouped := make(map[ctNATGroupKey][]addrRange)

	for _, raw := range bindings {
		binding := normalizeCTNATBinding(raw)
		if !binding.addrMin.IsValid() || !binding.addrMax.IsValid() ||
			binding.addrMin.Is6() != binding.addrMax.Is6() {
			continue
		}

		key := ctNATGroupKey{
			zone:   binding.zone,
			isSNAT: binding.isSNAT,
			is6:    binding.addrMin.Is6(),
		}
		grouped[key] = append(
			grouped[key],
			addrRange{
				min: binding.addrMin,
				max: binding.addrMax,
			},
		)
	}

	for key, ranges := range grouped {
		grouped[key] = mergeAddrRanges(ranges)
	}

	return grouped
}

func mergeAddrRanges(ranges []addrRange) []addrRange {
	if len(ranges) <= 1 {
		return ranges
	}

	slices.SortFunc(
		ranges,
		func(left, right addrRange) int {
			if cmp := left.min.Compare(right.min); cmp != 0 {
				return cmp
			}

			return left.max.Compare(right.max)
		},
	)

	merged := make([]addrRange, 0, len(ranges))

	current := ranges[0]
	for _, next := range ranges[1:] {
		nextAfterCurrent := current.max.Next()
		if next.min.Compare(current.max) <= 0 ||
			(nextAfterCurrent.IsValid() && next.min.Compare(nextAfterCurrent) <= 0) {
			if next.max.Compare(current.max) > 0 {
				current.max = next.max
			}

			continue
		}

		merged = append(merged, current)
		current = next
	}

	return append(merged, current)
}

func subtractAddrRanges(installed, desired []addrRange) []addrRange {
	if len(installed) == 0 || len(desired) == 0 {
		return slices.Clone(installed)
	}

	var result []addrRange

	for _, span := range installed {
		curMin := span.min
		curMax := span.max
		exhausted := false

		for _, keep := range desired {
			if keep.max.Compare(curMin) < 0 {
				continue
			}

			if keep.min.Compare(curMax) > 0 {
				break
			}

			if keep.min.Compare(curMin) > 0 {
				leftMax := keep.min.Prev()
				if leftMax.IsValid() && leftMax.Compare(curMin) >= 0 {
					result = append(result, addrRange{min: curMin, max: leftMax})
				}
			}

			if keep.max.Compare(curMax) >= 0 {
				exhausted = true

				break
			}

			nextMin := keep.max.Next()
			if !nextMin.IsValid() || nextMin.Compare(curMax) > 0 {
				exhausted = true

				break
			}

			curMin = nextMin
		}

		if !exhausted {
			result = append(result, addrRange{min: curMin, max: curMax})
		}
	}

	return result
}

func collectInstalledCTNAT(installed installedEntries) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	for _, entry := range installed.flows {
		if entry.cookie&mwanFlowMask != mwanFlowCookie {
			continue
		}

		extracted, err := extractCTNAT([]byte(entry.instructions), false)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, extracted...)
	}

	for _, group := range installed.groups {
		for _, rawBucket := range group.bucketWire {
			actionBytes, err := bucketActionBytes(rawBucket)
			if err != nil {
				return nil, err
			}

			extracted, err := extractCTNAT(actionBytes, true)
			if err != nil {
				return nil, err
			}

			bindings = append(bindings, extracted...)
		}
	}

	return bindings, nil
}

func bucketActionBytes(raw []byte) ([]byte, error) {
	if len(raw) < bucketHeaderLength {
		return nil, errFlowDescription
	}

	size := int(binary.BigEndian.Uint16(raw))
	actionsEnd := bucketHeaderLength + int(binary.BigEndian.Uint16(raw[2:]))
	if actionsEnd > size || size > len(raw) {
		return nil, errFlowDescription
	}

	return raw[bucketHeaderLength:actionsEnd], nil
}

func collectDesiredCTNAT(
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	installed installedEntries,
) ([]ctNATBinding, error) {
	buckets := make([][]openflow15.Bucket, len(groups))
	for idx, group := range groups {
		buckets[idx] = group.Buckets
	}

	return collectCTNATFromFlowsAndBuckets(flows, buckets, nil, installed)
}

func collectConfiguredCTNAT(
	compiled compiledOpenFlow,
	installed installedEntries,
) ([]ctNATBinding, error) {
	return collectCTNATFromFlowsAndBuckets(
		compiled.configuredFlows,
		compiled.allBuckets,
		compiled.preservedBuckets,
		installed,
	)
}

func collectCTNATFromFlowsAndBuckets(
	flows []*openflow15.FlowMod,
	bucketGroups [][]openflow15.Bucket,
	preservedBuckets map[int][]openflow15.Bucket,
	installed installedEntries,
) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	flowNAT, err := collectFlowCTNAT(flows)
	if err != nil {
		return nil, err
	}

	bindings = append(bindings, flowNAT...)

	preservedNAT, err := collectPreservedFlowCTNAT(installed)
	if err != nil {
		return nil, err
	}

	bindings = append(bindings, preservedNAT...)

	for _, buckets := range bucketGroups {
		bucketNAT, err := collectBucketsCTNAT(buckets)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, bucketNAT...)
	}

	for _, buckets := range preservedBuckets {
		bucketNAT, err := collectBucketsCTNAT(buckets)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, bucketNAT...)
	}

	return bindings, nil
}

func collectFlowCTNAT(flows []*openflow15.FlowMod) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	for _, flow := range flows {
		var buf bytes.Buffer

		for _, instruction := range flow.Instructions {
			encoded, err := marshalComparison(instruction)
			if err != nil {
				return nil, err
			}

			buf.Write(encoded)
		}

		extracted, err := extractCTNAT(buf.Bytes(), false)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, extracted...)
	}

	return bindings, nil
}

func collectPreservedFlowCTNAT(installed installedEntries) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	for id, keep := range installed.preservedFlows {
		if !keep {
			continue
		}

		entry, exists := installed.flows[id]
		if !exists {
			continue
		}

		extracted, err := extractCTNAT([]byte(entry.instructions), false)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, extracted...)
	}

	return bindings, nil
}

func collectBucketsCTNAT(buckets []openflow15.Bucket) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	for _, bucket := range buckets {
		var buf bytes.Buffer

		for _, action := range bucket.Actions {
			encoded, err := marshalComparison(action)
			if err != nil {
				return nil, err
			}

			buf.Write(encoded)
		}

		extracted, err := extractCTNAT(buf.Bytes(), true)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, extracted...)
	}

	return bindings, nil
}

// flushStaleCTEntries sends NXT_CT_FLUSH messages for each stale (zone, NAT
// address) pair followed by an OpenFlow Barrier Request to confirm completion.
//
// Callstack: OVS > OpenFlow > [CT flush] > switch
//
// Called by:
//
//	installOnSwitch (openflow.go)
//
// Calls:
//   - marshalCTFlush (native_linux.go)
//   - writeOpenFlow, sendOpenFlow, receiveOpenFlow (transport.go)
//
// What it does:
//  1. Encodes and sends NXT_CT_FLUSH for each address in each stale binding.
//     SNAT bindings flush both reply destination (outbound SNAT) and original
//     destination (inbound traffic to that WAN address); DNAT bindings flush
//     original destination.
//  2. Sends an OpenFlow Barrier Request and waits for the Barrier Reply,
//     collecting any OFPT_ERROR rejections.
//  3. Returns a *ctFlushError preserving stale bindings on failure so the
//     OVS worker can retry without rolling back the committed rules.
//
// Example:
//
//	After wan-a changes from 198.51.100.1 to 198.51.100.2, sends
//	NXT_CT_FLUSH for zone 10 address 198.51.100.1 and confirms via barrier.
func flushStaleCTEntries(
	ctx context.Context,
	conn net.Conn,
	stale []ctNATBinding,
) error {
	if len(stale) == 0 {
		return nil
	}

	for _, binding := range stale {
		for addr := binding.addrMin; addr.IsValid() &&
			addr.Compare(binding.addrMax) <= 0; addr = addr.Next() {
			if binding.isSNAT {
				if err := sendCTFlushMessage(ctx, conn, binding.zone, addr, true); err != nil {
					return &ctFlushError{stale: slices.Clone(stale), err: err}
				}
			}

			if err := sendCTFlushMessage(ctx, conn, binding.zone, addr, false); err != nil {
				return &ctFlushError{stale: slices.Clone(stale), err: err}
			}
		}
	}

	barrier := openflow15.NewBarrierRequest()
	if err := sendOpenFlow(ctx, conn, barrier); err != nil {
		return &ctFlushError{stale: slices.Clone(stale), err: err}
	}

	var rejected []error
	_, err := receiveOpenFlow(
		ctx,
		conn,
		openflow15.Type_BarrierReply,
		barrier.Xid,
		func(rejection *openFlowRejectionError) bool {
			if rejection.xid == barrier.Xid {
				return false
			}

			rejected = append(rejected, rejection)

			return true
		},
	)
	if err != nil {
		rejected = append(rejected, err)
	}

	if len(rejected) > 0 {
		joined := errors.Join(rejected...)
		slog.ErrorContext(
			ctx,
			"OVS conntrack flush failed",
			"stale_count",
			len(stale),
			"err",
			joined,
		)

		return &ctFlushError{stale: slices.Clone(stale), err: joined}
	}

	slog.InfoContext(ctx, "OVS conntrack flush completed", "stale_count", len(stale))

	return nil
}

func sendCTFlushMessage(
	ctx context.Context,
	conn net.Conn,
	zone uint16,
	addr netip.Addr,
	matchReplyDst bool,
) error {
	frame, err := marshalCTFlush(zone, addr, matchReplyDst)
	if err != nil {
		return err
	}

	if len(frame) < flowHeaderLength {
		return errOpenFlowHeader
	}

	header := openflow15.NewOfp15Header()
	binary.BigEndian.PutUint32(frame[ctFlushXIDOffset:flowHeaderLength], header.Xid)

	return writeOpenFlow(ctx, conn, frame)
}
