//go:build linux

package firewall

import (
	"bytes"
	"fmt"
	"log/slog"
	"net/netip"
	"slices"

	"github.com/google/nftables"
	"github.com/google/nftables/expr"
	"golang.org/x/sys/unix"
)

const (
	bitsPerByte          = 8
	fullByteMask         = 0xff
	intervalBoundPerItem = 2
)

func prefixMaskBytes(bits, byteLen int) []byte {
	mask := make([]byte, byteLen)
	remaining := bits

	for index := range mask {
		if remaining >= bitsPerByte {
			mask[index] = fullByteMask
			remaining -= bitsPerByte
		} else if remaining > 0 {
			mask[index] = byte(fullByteMask << (bitsPerByte - remaining))
			remaining = 0
		}
	}

	return mask
}

// intervalElements converts prefixes into sorted, merged half-open nftables
// interval elements so overlapping or adjacent CIDRs do not fail kernel checks.
func intervalElements(prefixes []netip.Prefix, ipv6 bool) ([]nftables.SetElement, error) {
	if len(prefixes) == 0 {
		return nil, nil
	}

	type addrRange struct {
		start netip.Addr
		end   netip.Addr
	}

	ranges := make([]addrRange, 0, len(prefixes))
	for _, prefix := range prefixes {
		masked := prefix.Masked()
		if !masked.IsValid() || masked.Addr().Is6() != ipv6 {
			slog.Warn("unsupported firewall interval prefix", "prefix", prefix)

			return nil, fmt.Errorf("%w: interval prefix %q", errUnsupportedToken, prefix)
		}

		ranges = append(
			ranges,
			addrRange{
				start: masked.Addr(),
				end:   lastAddrOfPrefix(masked),
			},
		)
	}

	slices.SortFunc(
		ranges,
		func(left, right addrRange) int {
			if cmp := left.start.Compare(right.start); cmp != 0 {
				return cmp
			}

			return left.end.Compare(right.end)
		},
	)

	merged := []addrRange{ranges[0]}
	for _, current := range ranges[1:] {
		last := &merged[len(merged)-1]
		nextAfterLast := last.end.Next()
		if current.start.Compare(last.end) <= 0 ||
			(nextAfterLast.IsValid() && current.start.Compare(nextAfterLast) <= 0) {
			if current.end.Compare(last.end) > 0 {
				last.end = current.end
			}

			continue
		}

		merged = append(merged, current)
	}

	elements := make([]nftables.SetElement, 0, len(merged)*intervalBoundPerItem)
	for _, entry := range merged {
		elements = append(elements, nftables.SetElement{Key: entry.start.AsSlice()})
		endNext := entry.end.Next()
		if !endNext.IsValid() {
			elements = append(
				elements,
				nftables.SetElement{
					Key:         make([]byte, len(entry.start.AsSlice())),
					IntervalEnd: true,
				},
			)

			continue
		}

		elements = append(
			elements,
			nftables.SetElement{
				Key:         endNext.AsSlice(),
				IntervalEnd: true,
			},
		)
	}

	return elements, nil
}

func lastAddrOfPrefix(prefix netip.Prefix) netip.Addr {
	raw := prefix.Addr().AsSlice()

	hostBits := prefix.Addr().BitLen() - prefix.Bits()
	for index := len(raw) - 1; index >= 0 && hostBits > 0; index-- {
		if hostBits >= bitsPerByte {
			raw[index] = fullByteMask
			hostBits -= bitsPerByte
		} else {
			raw[index] |= byte((1 << hostBits) - 1)
			hostBits = 0
		}
	}

	addr, _ := netip.AddrFromSlice(raw)

	return addr
}

func sortedByteSlices(values [][]byte) [][]byte {
	cloned := make([][]byte, 0, len(values))
	for _, value := range values {
		cloned = append(cloned, bytes.Clone(value))
	}

	slices.SortFunc(cloned, bytes.Compare)

	return cloned
}

func equalByteSlices(left, right [][]byte) bool {
	if len(left) != len(right) {
		return false
	}

	leftSorted := sortedByteSlices(left)
	rightSorted := sortedByteSlices(right)

	for index := range leftSorted {
		if !bytes.Equal(leftSorted[index], rightSorted[index]) {
			return false
		}
	}

	return true
}

func exprsEqual(
	actual []expr.Any,
	expected []expr.Any,
	resolveActualSet func(name string) (anonSetSpec, bool),
	expectedAnon map[string]anonSetSpec,
) bool {
	if len(actual) != len(expected) {
		return false
	}

	for index := range actual {
		if !singleExprEqual(actual[index], expected[index], resolveActualSet, expectedAnon) {
			return false
		}
	}

	return true
}

func singleExprEqual(
	actual expr.Any,
	expected expr.Any,
	resolveActualSet func(name string) (anonSetSpec, bool),
	expectedAnon map[string]anonSetSpec,
) bool {
	if matched, handled := matchExprEqual(actual, expected); handled {
		return matched
	}

	return actionExprEqual(actual, expected, resolveActualSet, expectedAnon)
}

func matchExprEqual(actual, expected expr.Any) (bool, bool) {
	switch exp := expected.(type) {
	case *expr.Meta:
		act, ok := actual.(*expr.Meta)

		return ok && act.Key == exp.Key && act.SourceRegister == exp.SourceRegister &&
			act.Register == exp.Register, true
	case *expr.Ct:
		act, ok := actual.(*expr.Ct)

		return ok && act.Key == exp.Key && act.SourceRegister == exp.SourceRegister &&
			act.Register == exp.Register && act.Direction == exp.Direction, true
	case *expr.Payload:
		act, ok := actual.(*expr.Payload)

		return ok && act.Base == exp.Base && act.Offset == exp.Offset && act.Len == exp.Len &&
			act.DestRegister == exp.DestRegister && act.SourceRegister == exp.SourceRegister, true
	case *expr.Bitwise:
		act, ok := actual.(*expr.Bitwise)

		return ok && act.SourceRegister == exp.SourceRegister &&
			act.DestRegister == exp.DestRegister &&
			act.Len == exp.Len &&
			bytes.Equal(act.Mask, exp.Mask) &&
			bytes.Equal(act.Xor, exp.Xor), true
	case *expr.Cmp:
		act, ok := actual.(*expr.Cmp)

		return ok && act.Op == exp.Op && act.Register == exp.Register &&
			bytes.Equal(act.Data, exp.Data), true
	default:
		return false, false
	}
}

func actionExprEqual(
	actual expr.Any,
	expected expr.Any,
	resolveActualSet func(name string) (anonSetSpec, bool),
	expectedAnon map[string]anonSetSpec,
) bool {
	switch exp := expected.(type) {
	case *expr.Immediate:
		act, ok := actual.(*expr.Immediate)

		return ok && act.Register == exp.Register && bytes.Equal(act.Data, exp.Data)
	case *expr.Lookup:
		return lookupExprEqual(actual, exp, resolveActualSet, expectedAnon)
	case *expr.Limit:
		act, ok := actual.(*expr.Limit)

		return ok && act.Type == exp.Type && act.Rate == exp.Rate && act.Unit == exp.Unit &&
			act.Burst == exp.Burst && act.Over == exp.Over
	case *expr.Log:
		act, ok := actual.(*expr.Log)

		return ok && act.Key&(1<<unix.NFTA_LOG_PREFIX) != 0 &&
			act.Flags == exp.Flags &&
			bytes.Equal(bytes.TrimRight(act.Data, "\x00"), bytes.TrimRight(exp.Data, "\x00"))
	case *expr.NAT:
		act, ok := actual.(*expr.NAT)
		if !ok || act.Type != exp.Type || act.Family != exp.Family ||
			act.RegAddrMin != exp.RegAddrMin {
			return false
		}

		// A single-address NAT leaves RegAddrMax zero on write while the kernel
		// echoes RegAddrMax equal to RegAddrMin. Accept both.
		if exp.RegAddrMax == 0 {
			return act.RegAddrMax == 0 || act.RegAddrMax == act.RegAddrMin
		}

		return act.RegAddrMax == exp.RegAddrMax
	case *expr.Masq:
		_, ok := actual.(*expr.Masq)

		return ok
	case *expr.Verdict:
		act, ok := actual.(*expr.Verdict)

		return ok && act.Kind == exp.Kind && act.Chain == exp.Chain
	default:
		return false
	}
}

func lookupExprEqual(
	actual expr.Any,
	expected *expr.Lookup,
	resolveActualSet func(name string) (anonSetSpec, bool),
	expectedAnon map[string]anonSetSpec,
) bool {
	act, ok := actual.(*expr.Lookup)
	if !ok || act.SourceRegister != expected.SourceRegister || act.Invert != expected.Invert {
		return false
	}

	if wantAnon, isAnon := expectedAnon[expected.SetName]; isAnon {
		gotAnon, found := resolveActualSet(act.SetName)

		return found && gotAnon.keyType == wantAnon.keyType &&
			equalByteSlices(gotAnon.elements, wantAnon.elements)
	}

	return act.SetName == expected.SetName
}
