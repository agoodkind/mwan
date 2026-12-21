package pd

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
	"sort"
	"strings"
)

const maxNetworkctlPrefixBits = 60

var (
	errDecodeNetworkctlJSON     = errors.New("decode networkctl JSON")
	errDecodeNetworkctlPrefixes = errors.New("decode networkctl delegated prefixes")
	errScanNetworkctlCIDRs      = errors.New("scan networkctl CIDRs")
	errDecodeNetworkctlObject   = errors.New("decode networkctl object")
	errDecodeNetworkctlArray    = errors.New("decode networkctl array")
	errDecodeCIDRString         = errors.New("decode CIDR string")
	errDecodeCIDRArray          = errors.New("decode CIDR array")
	errDecodeCIDRObject         = errors.New("decode CIDR object")
)

func (s *DefaultSource) prefixFromNetworkctl(
	ctx context.Context,
	iface string,
) (netip.Prefix, bool, error) {
	log := s.log
	if log == nil {
		log = slog.Default()
	}

	output, err := s.command(ctx, log, "networkctl", []string{"status", iface, "--json=short"})
	if err != nil {
		log.WarnContext(ctx, "pd: networkctl failed", "iface", iface, "err", err)

		return netip.Prefix{}, false, fmt.Errorf("networkctl status %s: %w", iface, err)
	}

	prefixes, err := UnmarshalNetworkctlPrefixes(output)
	if err != nil {
		log.WarnContext(ctx, "pd: parse networkctl JSON failed", "iface", iface, "err", err)

		return netip.Prefix{}, false, fmt.Errorf("parse networkctl status %s: %w", iface, err)
	}

	if len(prefixes) == 0 {
		return netip.Prefix{}, false, nil
	}

	return prefixes[0], true, nil
}

// UnmarshalNetworkctlPrefixes extracts sorted unique delegated IPv6 prefixes
// from a networkctl status --json output payload.
//
// DefaultSource.prefixFromNetworkctl and unit tests invoke this function to
// read DelegatedPrefix and DelegatedPrefixes fields. When neither field is
// present, it scans all JSON string values for IPv6 CIDRs of length <= /60.
//
// Example:
//
//	A networkctl JSON payload reporting DelegatedPrefixes
//	["2001:db8:b::/56", "2001:db8:a::/60"] returns those prefixes sorted.
func UnmarshalNetworkctlPrefixes(data []byte) ([]netip.Prefix, error) {
	prefixes := make([]netip.Prefix, 0)
	var raw json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		slog.Warn("pd: decode networkctl JSON failed", "err", err)

		return nil, fmt.Errorf("%w: %w", errDecodeNetworkctlJSON, err)
	}

	if err := unmarshalNetworkctlPrefixFields(raw, &prefixes); err != nil {
		slog.Warn("pd: decode networkctl prefixes failed", "err", err)

		return nil, fmt.Errorf("%w: %w", errDecodeNetworkctlPrefixes, err)
	}

	// Fallback matching find-pd-prefixes.sh: networkctl output shape varies
	// across systemd versions, so when no DelegatedPrefix* key is present,
	// scan every string value for an IPv6 CIDR no longer than /60. Without
	// this a valid delegation can be missed and the slower probes take over.
	if len(prefixes) == 0 {
		if err := unmarshalCIDRStrings(raw, maxNetworkctlPrefixBits, &prefixes); err != nil {
			slog.Warn("pd: scan networkctl CIDRs failed", "err", err)

			return nil, fmt.Errorf("%w: %w", errScanNetworkctlCIDRs, err)
		}
	}

	return uniqueSortedPrefixes(prefixes), nil
}

func unmarshalNetworkctlPrefixFields(raw json.RawMessage, prefixes *[]netip.Prefix) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}

	switch raw[0] {
	case '{':
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			slog.Warn("pd: decode networkctl object failed", "err", err)

			return fmt.Errorf("%w: %w", errDecodeNetworkctlObject, err)
		}

		for key, value := range object {
			if isDelegatedPrefixKey(key) {
				if err := unmarshalCIDRStrings(
					value,
					maxNetworkctlPrefixBits,
					prefixes,
				); err != nil {
					return err
				}

				continue
			}

			if err := unmarshalNetworkctlPrefixFields(value, prefixes); err != nil {
				return err
			}
		}
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			slog.Warn("pd: decode networkctl array failed", "err", err)

			return fmt.Errorf("%w: %w", errDecodeNetworkctlArray, err)
		}

		for _, item := range items {
			if err := unmarshalNetworkctlPrefixFields(item, prefixes); err != nil {
				return err
			}
		}
	}

	return nil
}

func isDelegatedPrefixKey(key string) bool {
	return key == "DelegatedPrefixes" || key == "DelegatedPrefix"
}

func unmarshalCIDRStrings(
	raw json.RawMessage,
	maxBits int,
	prefixes *[]netip.Prefix,
) error {
	raw = bytes.TrimSpace(raw)
	if len(raw) == 0 {
		return nil
	}

	switch raw[0] {
	case '"':
		var value string
		if err := json.Unmarshal(raw, &value); err != nil {
			slog.Warn("pd: decode CIDR string failed", "err", err)

			return fmt.Errorf("%w: %w", errDecodeCIDRString, err)
		}

		prefix, ok := parseIPv6PrefixText(value, maxBits)
		if ok {
			*prefixes = append(*prefixes, prefix)
		}
	case '[':
		var items []json.RawMessage
		if err := json.Unmarshal(raw, &items); err != nil {
			slog.Warn("pd: decode CIDR array failed", "err", err)

			return fmt.Errorf("%w: %w", errDecodeCIDRArray, err)
		}

		for _, item := range items {
			if err := unmarshalCIDRStrings(item, maxBits, prefixes); err != nil {
				return err
			}
		}
	case '{':
		var object map[string]json.RawMessage
		if err := json.Unmarshal(raw, &object); err != nil {
			return fmt.Errorf("%w: %w", errDecodeCIDRObject, err)
		}

		for _, value := range object {
			if err := unmarshalCIDRStrings(value, maxBits, prefixes); err != nil {
				return err
			}
		}
	}

	return nil
}

func parseIPv6PrefixText(text string, maxBits int) (netip.Prefix, bool) {
	prefix, err := netip.ParsePrefix(strings.TrimSpace(text))
	if err != nil {
		return netip.Prefix{}, false
	}

	prefix = prefix.Masked()
	if !prefix.Addr().Is6() {
		return netip.Prefix{}, false
	}

	if maxBits >= 0 && prefix.Bits() > maxBits {
		return netip.Prefix{}, false
	}

	return prefix, true
}

func uniqueSortedPrefixes(prefixes []netip.Prefix) []netip.Prefix {
	byString := make(map[string]netip.Prefix, len(prefixes))

	keys := make([]string, 0, len(prefixes))
	for _, prefix := range prefixes {
		key := prefix.String()
		if _, ok := byString[key]; ok {
			continue
		}

		byString[key] = prefix
		keys = append(keys, key)
	}

	sort.Strings(keys)

	result := make([]netip.Prefix, 0, len(keys))
	for _, key := range keys {
		result = append(result, byString[key])
	}

	return result
}
