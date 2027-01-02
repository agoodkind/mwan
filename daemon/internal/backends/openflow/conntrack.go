package openflow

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

	"goodkind.io/mwan/core/ovs"
)

const ctFlushXIDOffset = 4

var errCTFlushFailed = errors.New("OVS conntrack flush failed")

type ctNATBinding = ovs.CTNATBinding

// CTFlushError reports a failure while flushing stale conntrack entries after
// a bundle commit. Stale preserves the bindings for retry.
type CTFlushError = ctFlushError

type ctFlushError struct {
	stale []ctNATBinding
	err   error
}

func (e *ctFlushError) Error() string {
	return fmt.Sprintf("%s: %v", errCTFlushFailed, e.err)
}

func (e *ctFlushError) Unwrap() error { return e.err }

// Stale returns a copy of the conntrack NAT bindings that failed to flush.
//
// What it does:
//  1. Clones the recorded stale binding slice so callers
//     cannot mutate the error value.
//
// Example:
//
//	failed flush for 192.0.2.9 -> [192.0.2.9]
func (e *ctFlushError) Stale() []ovs.CTNATBinding {
	return slices.Clone(e.stale)
}

// IsCTFlushError reports whether err is a conntrack flush failure.
//
// What it does:
//  1. Checks whether err matches *ctFlushError via
//     [errors.AsType].
//
// Example:
//
//	conntrack flush error -> true
func IsCTFlushError(err error) bool {
	return isCTFlushError(err)
}

func isCTFlushError(err error) bool {
	_, ok := errors.AsType[*ctFlushError](err)

	return ok
}

func normalizeCTNATBinding(binding ctNATBinding) ctNATBinding {
	binding.AddrMin = binding.AddrMin.Unmap()
	binding.AddrMax = binding.AddrMax.Unmap()
	if !binding.AddrMax.IsValid() {
		binding.AddrMax = binding.AddrMin
	}

	if binding.AddrMin.IsValid() && binding.AddrMax.Compare(binding.AddrMin) < 0 {
		binding.AddrMin, binding.AddrMax = binding.AddrMax, binding.AddrMin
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

// StaleCTNATBindings returns installed NAT bindings that are absent from the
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
//
// StaleCTNATBindings returns installed NAT bindings that are absent from the
// desired binding set.
func StaleCTNATBindings(installed, desired []ovs.CTNATBinding) []ovs.CTNATBinding {
	return staleCTNATBindings(installed, desired)
}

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
					Zone:    key.zone,
					IsSNAT:  key.isSNAT,
					AddrMin: span.min,
					AddrMax: span.max,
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
		if !binding.AddrMin.IsValid() || !binding.AddrMax.IsValid() ||
			binding.AddrMin.Is6() != binding.AddrMax.Is6() {
			continue
		}

		key := ctNATGroupKey{
			zone:   binding.Zone,
			isSNAT: binding.IsSNAT,
			is6:    binding.AddrMin.Is6(),
		}
		grouped[key] = append(
			grouped[key],
			addrRange{
				min: binding.AddrMin,
				max: binding.AddrMax,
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

func collectInstalledCTNAT(
	parser ovs.FlowParser,
	installed installedEntries,
) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	for _, entry := range installed.flows {
		if entry.cookie&mwanFlowMask != mwanFlowCookie {
			continue
		}

		extracted, err := parser.ExtractCTNAT([]byte(entry.instructions), false)
		if err != nil {
			slog.Error("CT NAT extraction from flow failed", "err", err)

			return nil, fmt.Errorf("extract CT NAT bindings: %w", err)
		}

		bindings = append(bindings, extracted...)
	}

	for _, group := range installed.groups {
		for _, rawBucket := range group.bucketWire {
			actionBytes, err := bucketActionBytes(rawBucket)
			if err != nil {
				return nil, err
			}

			extracted, err := parser.ExtractCTNAT(actionBytes, true)
			if err != nil {
				slog.Error("CT NAT extraction from group bucket failed", "err", err)

				return nil, fmt.Errorf("extract bucket CT NAT bindings: %w", err)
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
	parser ovs.FlowParser,
	flows []*openflow15.FlowMod,
	groups []*openflow15.GroupMod,
	installed installedEntries,
) ([]ctNATBinding, error) {
	buckets := make([][]openflow15.Bucket, len(groups))
	for idx, group := range groups {
		buckets[idx] = group.Buckets
	}

	return collectCTNATFromFlowsAndBuckets(parser, flows, buckets, nil, installed)
}

func collectConfiguredCTNAT(
	parser ovs.FlowParser,
	compiled compiledOpenFlow,
	installed installedEntries,
) ([]ctNATBinding, error) {
	return collectCTNATFromFlowsAndBuckets(
		parser,
		compiled.configuredFlows,
		compiled.allBuckets,
		compiled.preservedBuckets,
		installed,
	)
}

func collectCTNATFromFlowsAndBuckets(
	parser ovs.FlowParser,
	flows []*openflow15.FlowMod,
	bucketGroups [][]openflow15.Bucket,
	preservedBuckets map[int][]openflow15.Bucket,
	installed installedEntries,
) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	flowNAT, err := collectFlowCTNAT(parser, flows)
	if err != nil {
		return nil, err
	}

	bindings = append(bindings, flowNAT...)

	preservedNAT, err := collectPreservedFlowCTNAT(parser, installed)
	if err != nil {
		return nil, err
	}

	bindings = append(bindings, preservedNAT...)

	for _, buckets := range bucketGroups {
		bucketNAT, err := collectBucketsCTNAT(parser, buckets)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, bucketNAT...)
	}

	for _, buckets := range preservedBuckets {
		bucketNAT, err := collectBucketsCTNAT(parser, buckets)
		if err != nil {
			return nil, err
		}

		bindings = append(bindings, bucketNAT...)
	}

	return bindings, nil
}

func collectFlowCTNAT(
	parser ovs.FlowParser,
	flows []*openflow15.FlowMod,
) ([]ctNATBinding, error) {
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

		extracted, err := parser.ExtractCTNAT(buf.Bytes(), false)
		if err != nil {
			slog.Error("CT NAT extraction from desired flow failed", "err", err)

			return nil, fmt.Errorf("extract desired CT NAT bindings: %w", err)
		}

		bindings = append(bindings, extracted...)
	}

	return bindings, nil
}

func collectPreservedFlowCTNAT(
	parser ovs.FlowParser,
	installed installedEntries,
) ([]ctNATBinding, error) {
	var bindings []ctNATBinding

	for id, keep := range installed.preservedFlows {
		if !keep {
			continue
		}

		entry, exists := installed.flows[id]
		if !exists {
			continue
		}

		extracted, err := parser.ExtractCTNAT([]byte(entry.instructions), false)
		if err != nil {
			slog.Error("CT NAT extraction from preserved flow failed", "err", err)

			return nil, fmt.Errorf("extract preserved CT NAT bindings: %w", err)
		}

		bindings = append(bindings, extracted...)
	}

	return bindings, nil
}

func collectBucketsCTNAT(
	parser ovs.FlowParser,
	buckets []openflow15.Bucket,
) ([]ctNATBinding, error) {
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

		extracted, err := parser.ExtractCTNAT(buf.Bytes(), true)
		if err != nil {
			slog.Error("CT NAT extraction from desired group bucket failed", "err", err)

			return nil, fmt.Errorf("extract desired bucket CT NAT bindings: %w", err)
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
//   - FlowParser.MarshalCTFlush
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
	parser ovs.FlowParser,
	conn net.Conn,
	stale []ctNATBinding,
) error {
	if len(stale) == 0 {
		return nil
	}

	for _, binding := range stale {
		for addr := binding.AddrMin; addr.IsValid() &&
			addr.Compare(binding.AddrMax) <= 0; addr = addr.Next() {
			if binding.IsSNAT {
				if err := sendCTFlushMessage(
					ctx,
					parser,
					conn,
					binding.Zone,
					addr,
					true,
				); err != nil {
					return &ctFlushError{stale: slices.Clone(stale), err: err}
				}
			}

			if err := sendCTFlushMessage(ctx, parser, conn, binding.Zone, addr, false); err != nil {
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
	parser ovs.FlowParser,
	conn net.Conn,
	zone uint16,
	addr netip.Addr,
	matchReplyDst bool,
) error {
	frame, err := parser.MarshalCTFlush(zone, addr, matchReplyDst)
	if err != nil {
		slog.Error("CT flush encoding failed", "zone", zone, "addr", addr, "err", err)

		return fmt.Errorf("marshal CT flush: %w", err)
	}

	if len(frame) < flowHeaderLength {
		return errOpenFlowHeader
	}

	header := openflow15.NewOfp15Header()
	binary.BigEndian.PutUint32(frame[ctFlushXIDOffset:flowHeaderLength], header.Xid)

	return writeOpenFlow(ctx, conn, frame)
}
