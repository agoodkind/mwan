// Package nptpolicy defines RFC 6296 address mappings independently of
// packet backends.
package nptpolicy

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net/netip"
)

// MaxExceptions preserves the exception bound required by the BPF fallback.
const MaxExceptions = 16

const (
	onesComplementMask  = 0xffff
	wordBitShift        = 16
	ipv6ShortPrefixBits = 48
	maxBitIndexInByte   = 7
)

var (
	errInvalidPrefixPair = errors.New(
		"NPTv6 pair requires canonical IPv6 unicast prefixes at most /64",
	)
	errZeroPairID        = errors.New("NPTv6 pair requires a nonzero identity")
	errTooManyExceptions = errors.New("NPTv6 pair exceeds maximum exceptions per direction")
	errNonIPv6Exception  = errors.New("NPTv6 pair exception is not IPv6")
	errOutsidePrefix     = errors.New("address is outside the translatable part of prefix")
	errExcludedZeroIID   = errors.New("address uses the RFC 6296 excluded zero identifier")
	errNoCorrectionWord  = errors.New("address has no RFC 6296 correction word")
)

// PrefixPair requires canonical IPv6 unicast prefixes of at most /64 and a
// nonzero ID.
type PrefixPair struct {
	ID                    uint16
	Internal              netip.Prefix
	External              netip.Prefix
	SourceExceptions      []netip.Addr
	DestinationExceptions []netip.Addr
}

// ValidatePair checks prefix and exception constraints required by the
// kernel NPTv6 program before installation or translation.
//
// TranslateAddress and backend policy loaders call ValidatePair to reject
// non-canonical prefixes, prefixes longer than /64, zero IDs, non-IPv6
// exceptions, and exception slices larger than MaxExceptions.
//
// For example, a pair mapping fd00:1::/64 to 2001:db8:a::/64 with ID 1
// passes, while a /72 prefix or ID 0 is rejected.
func ValidatePair(pair PrefixPair) error {
	for _, prefix := range []netip.Prefix{pair.Internal, pair.External} {
		if !prefix.IsValid() || !prefix.Addr().Is6() || prefix.Addr().Is4In6() ||
			prefix.Bits() > 64 ||
			!prefix.Addr().IsGlobalUnicast() ||
			prefix != prefix.Masked() {
			return fmt.Errorf(
				"%w: %s / %s",
				errInvalidPrefixPair,
				pair.Internal,
				pair.External,
			)
		}
	}

	if pair.ID == 0 {
		return errZeroPairID
	}

	if len(pair.SourceExceptions) > MaxExceptions ||
		len(pair.DestinationExceptions) > MaxExceptions {
		return fmt.Errorf(
			"%w: pair %d exceeds %d",
			errTooManyExceptions,
			pair.ID,
			MaxExceptions,
		)
	}

	for _, addresses := range [][]netip.Addr{pair.SourceExceptions, pair.DestinationExceptions} {
		for _, addr := range addresses {
			if !addr.Is6() || addr.Is4In6() {
				return fmt.Errorf("%w: pair %d exception %s", errNonIPv6Exception, pair.ID, addr)
			}
		}
	}

	return nil
}

func fold(value uint32) uint16 {
	for value > onesComplementMask {
		value = value&onesComplementMask + value>>wordBitShift
	}

	return uint16(value)
}

// Adjustment supplies the checksum correction stored in each BPF policy.
func Adjustment(from, to netip.Prefix) uint16 {
	f, t := from.Addr().As16(), to.Addr().As16()
	var source, target uint32

	for i := 0; i < 8; i += 2 {
		source += uint32(binary.BigEndian.Uint16(f[i : i+2]))
		target += uint32(binary.BigEndian.Uint16(t[i : i+2]))
	}

	return fold(uint32(fold(source)) + uint32(^fold(target)))
}

// TranslateAddress translates an IPv6 address between pair's prefixes.
// It rejects any address with no available RFC 6296 correction word.
func TranslateAddress(pair PrefixPair, address netip.Addr, outbound bool) (netip.Addr, error) {
	if err := ValidatePair(pair); err != nil {
		return netip.Addr{}, err
	}

	fromPrefix, toPrefix := pair.External, pair.Internal
	if outbound {
		fromPrefix, toPrefix = pair.Internal, pair.External
	}

	bits := max(fromPrefix.Bits(), toPrefix.Bits())
	if !netip.PrefixFrom(fromPrefix.Addr(), bits).Contains(address) {
		return netip.Addr{}, fmt.Errorf(
			"%w: %s outside %s",
			errOutsidePrefix,
			address,
			fromPrefix,
		)
	}

	result, replacement := address.As16(), toPrefix.Addr().As16()
	word := 3
	if bits > ipv6ShortPrefixBits {
		word = 4
		allZero := true

		for i := 8; i < 16; i++ {
			allZero = allZero && result[i] == 0
		}

		if allZero {
			return netip.Addr{}, fmt.Errorf(
				"%w: %s",
				errExcludedZeroIID,
				address,
			)
		}

		for word < 8 && binary.BigEndian.Uint16(result[word*2:word*2+2]) == onesComplementMask {
			word++
		}
	}

	if word == 8 || binary.BigEndian.Uint16(result[word*2:word*2+2]) == onesComplementMask {
		return netip.Addr{}, fmt.Errorf("%w: %s", errNoCorrectionWord, address)
	}

	for bit := range bits {
		mask := byte(1 << (maxBitIndexInByte - bit%8))
		result[bit/8] = result[bit/8]&^mask | replacement[bit/8]&mask
	}

	value := fold(
		uint32(
			binary.BigEndian.Uint16(result[word*2:word*2+2]),
		) + uint32(
			Adjustment(fromPrefix, toPrefix),
		),
	)
	if value == onesComplementMask {
		value = 0
	}

	binary.BigEndian.PutUint16(result[word*2:word*2+2], value)

	return netip.AddrFrom16(result), nil
}
