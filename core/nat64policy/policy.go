// Package nat64policy defines RFC 7915 and RFC 6146 NAT64
// domain rules independently of config loaders and packet
// dataplanes.
package nat64policy

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"
)

const (
	// PrefixBits is the required RFC 6052 prefix length
	// for well-known and network-specific NAT64 prefixes.
	PrefixBits = 96

	// ModeSIIT selects stateless IPv6/IPv4 translation.
	ModeSIIT = "siit"

	// ModePool selects dynamic per-client IPv4 allocation.
	ModePool = "pool"

	// ModeBIB selects stateful RFC 6146 port translation.
	ModeBIB = "bib"

	// Dir6To4 translates outbound IPv6 packets to IPv4.
	Dir6To4 = "6to4"

	// Dir4To6 translates return IPv4 packets to IPv6.
	Dir4To6 = "4to6"
)

// ErrInvalidRule reports a NAT64 rule that violates
// mode, direction, prefix, range, or endpoint invariants.
var ErrInvalidRule = errors.New(
	"nat64 action requires valid mode, direction, /96 prefix, and addressing",
)

// Rule describes one NAT64 translation intent shared by
// config loaders, policy validators, and dataplane
// compilers.
type Rule struct {
	Mode            string  `json:"mode"`
	Direction       string  `json:"direction"`
	Prefix          string  `json:"prefix"`
	Zone            *uint16 `json:"zone,omitempty"`
	SourceIPv4      string  `json:"source-ipv4,omitempty"`
	DestinationIPv6 string  `json:"destination-ipv6,omitempty"`
	PoolStart       string  `json:"pool-start,omitempty"`
	PoolEnd         string  `json:"pool-end,omitempty"`
	PortMin         *uint16 `json:"port-min,omitempty"`
	PortMax         *uint16 `json:"port-max,omitempty"`
}

// AddressValidator is an outbound port that validates
// IPv4 endpoint strings according to caller context
// (for example unresolved lease placeholders during
// config load or resolved literal addresses during
// OpenFlow rendering).
type AddressValidator interface {
	ValidateIPv4(field string, raw string) error
}

// AddressValidatorFunc adapts a plain function to
// AddressValidator.
type AddressValidatorFunc func(field string, raw string) error

// ValidateIPv4 checks one IPv4 operand using the
// wrapped function.
//
// Callstack: config/ovs > nat64policy > [validator port]
//
// Called by:
//
//	Validate (policy.go)
//
// What it does:
//  1. Delegates IPv4 operand validation to the caller's
//     context-specific adapter without coupling core
//     NAT64 rules to placeholders or switch syntax.
//
// Example:
//
//	Config loading injects a placeholder validator that
//	accepts ${ipv4-address:isp-a}, while OpenFlow
//	rendering injects a resolved-token validator.
func (fn AddressValidatorFunc) ValidateIPv4(field string, raw string) error {
	return fn(field, raw)
}

// Copy returns an independent deep copy of rule.
//
// Callstack: ovsconfig > [nat64policy.Copy]
//
// Called by:
//
//	Action.Copy (ovsconfig/openflow.go)
//
// What it does:
//  1. Clones optional Zone, PortMin, and PortMax
//     pointers so later mutations do not alias stored
//     configuration snapshots.
//
// Example:
//
//	Copying a BIB rule with ports 40000..49999 returns
//	a separate Rule with independent port bounds.
func (rule *Rule) Copy() *Rule {
	if rule == nil {
		return nil
	}

	copied := *rule
	copied.Zone = cloneUint16Ptr(rule.Zone)
	copied.PortMin = cloneUint16Ptr(rule.PortMin)
	copied.PortMax = cloneUint16Ptr(rule.PortMax)

	return &copied
}

// Validate enforces RFC 6052, RFC 7915, and RFC 6146
// invariants for one NAT64 rule.
//
// Callstack: networkjson/ovs > [nat64policy.Validate]
//
// Called by:
//
//	validateNAT64Action (networkjson/openflow.go)
//	renderNAT64 (controller/modules/ovs/instructions.go)
//
// Calls:
//   - validatePrefix (policy.go)
//   - validateModeFields (policy.go)
//   - validateAddresses (policy.go)
//
// What it does:
//  1. Rejects any prefix that is not a canonical /96
//     IPv6 prefix and rejects unknown directions.
//  2. Enforces mode-specific zone, pool, port, and
//     endpoint rules for SIIT, dynamic pool, and BIB.
//  3. Delegates IPv4 operand syntax checks to
//     ipv4Validator and checks literal IPv4 range order.
//
// Example:
//
//	A BIB 6to4 rule with prefix 64:ff9b::/96, zone 11,
//	pool 203.0.113.11..203.0.113.11, and ports
//	40000..49999 passes, while a /64 prefix fails.
func Validate(rule Rule, ipv4Validator AddressValidator) error {
	if err := validatePrefix(rule.Prefix); err != nil {
		return err
	}

	if rule.Direction != Dir6To4 && rule.Direction != Dir4To6 {
		err := fmt.Errorf("%w: invalid direction %q", ErrInvalidRule, rule.Direction)
		slog.Error("nat64policy: invalid direction", "direction", rule.Direction, "err", err)

		return err
	}

	if err := validateModeFields(rule); err != nil {
		return err
	}

	return validateAddresses(rule, ipv4Validator)
}

func validatePrefix(raw string) error {
	prefix, err := netip.ParsePrefix(raw)
	if err != nil || !prefix.Addr().Is6() || prefix.Addr().Is4In6() {
		wrapErr := fmt.Errorf("%w: prefix %q is not IPv6", ErrInvalidRule, raw)
		slog.Error("nat64policy: invalid prefix", "prefix", raw, "err", wrapErr)

		return wrapErr
	}

	if prefix.Bits() != PrefixBits || prefix != prefix.Masked() {
		wrapErr := fmt.Errorf("%w: prefix %q must be canonical /96", ErrInvalidRule, raw)
		slog.Error("nat64policy: prefix must be canonical /96", "prefix", raw, "err", wrapErr)

		return wrapErr
	}

	return nil
}

func validateModeFields(rule Rule) error {
	if rule.PoolEnd != "" && rule.PoolStart == "" {
		err := fmt.Errorf("%w: pool-end requires pool-start", ErrInvalidRule)
		slog.Error("nat64policy: pool-end requires pool-start", "err", err)

		return err
	}

	if rule.PortMax != nil && (rule.PortMin == nil || *rule.PortMax < *rule.PortMin) {
		err := fmt.Errorf("%w: port-max must not be below port-min", ErrInvalidRule)
		slog.Error("nat64policy: invalid port bounds", "err", err)

		return err
	}

	switch rule.Mode {
	case ModeSIIT:
		return validateSIIT(rule)
	case ModePool:
		return validatePool(rule)
	case ModeBIB:
		return validateBIB(rule)
	default:
		err := fmt.Errorf("%w: invalid nat64 mode %q", ErrInvalidRule, rule.Mode)
		slog.Error("nat64policy: invalid nat64 mode", "mode", rule.Mode, "err", err)

		return err
	}
}

func validateSIIT(rule Rule) error {
	if rule.Zone != nil || rule.PoolStart != "" || rule.PoolEnd != "" ||
		rule.PortMin != nil || rule.PortMax != nil {
		err := fmt.Errorf("%w: siit forbids zone, pool, and port bounds", ErrInvalidRule)
		slog.Error("nat64policy: invalid siit options", "err", err)

		return err
	}

	if rule.Direction == Dir6To4 && rule.SourceIPv4 == "" {
		err := fmt.Errorf("%w: siit 6to4 requires source-ipv4", ErrInvalidRule)
		slog.Error("nat64policy: missing siit source-ipv4", "err", err)

		return err
	}

	if rule.Direction == Dir4To6 && rule.DestinationIPv6 == "" {
		err := fmt.Errorf("%w: siit 4to6 requires destination-ipv6", ErrInvalidRule)
		slog.Error("nat64policy: missing siit destination-ipv6", "err", err)

		return err
	}

	return nil
}

func validatePool(rule Rule) error {
	if rule.Zone == nil || *rule.Zone == 0 || rule.PortMin != nil || rule.PortMax != nil {
		err := fmt.Errorf("%w: pool requires non-zero zone and forbids port bounds", ErrInvalidRule)
		slog.Error("nat64policy: invalid pool options", "err", err)

		return err
	}

	if rule.Direction == Dir6To4 && rule.PoolStart == "" {
		err := fmt.Errorf("%w: pool 6to4 requires pool-start", ErrInvalidRule)
		slog.Error("nat64policy: missing pool-start", "err", err)

		return err
	}

	return nil
}

func validateBIB(rule Rule) error {
	if rule.Zone == nil || *rule.Zone == 0 {
		err := fmt.Errorf("%w: bib requires non-zero zone", ErrInvalidRule)
		slog.Error("nat64policy: missing bib zone", "err", err)

		return err
	}

	if rule.Direction == Dir6To4 {
		if rule.PoolStart == "" || rule.PortMin == nil || *rule.PortMin == 0 {
			err := fmt.Errorf(
				"%w: bib 6to4 requires pool-start and non-zero port-min",
				ErrInvalidRule,
			)
			slog.Error("nat64policy: missing bib pool or port-min", "err", err)

			return err
		}
	}

	return nil
}

func validateAddresses(rule Rule, ipv4Validator AddressValidator) error {
	if rule.DestinationIPv6 != "" {
		addr, err := netip.ParseAddr(rule.DestinationIPv6)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			wrapErr := fmt.Errorf(
				"%w: destination-ipv6 %q is not IPv6",
				ErrInvalidRule,
				rule.DestinationIPv6,
			)
			slog.Error(
				"nat64policy: invalid destination-ipv6",
				"addr",
				rule.DestinationIPv6,
				"err",
				wrapErr,
			)

			return wrapErr
		}
	}

	ipv4Fields := []struct {
		name  string
		value string
	}{
		{name: "source-ipv4", value: rule.SourceIPv4},
		{name: "pool-start", value: rule.PoolStart},
		{name: "pool-end", value: rule.PoolEnd},
	}

	for _, field := range ipv4Fields {
		if field.value == "" {
			continue
		}

		if ipv4Validator != nil {
			if err := ipv4Validator.ValidateIPv4(field.name, field.value); err != nil {
				wrapErr := fmt.Errorf("validate nat64 %s: %w", field.name, err)
				slog.Error(
					"nat64policy: invalid ipv4 operand",
					"field",
					field.name,
					"value",
					field.value,
					"err",
					wrapErr,
				)

				return wrapErr
			}
		} else if err := validateLiteralIPv4(field.value); err != nil {
			wrapErr := fmt.Errorf("%w: %s %q is not IPv4", ErrInvalidRule, field.name, field.value)
			slog.Error(
				"nat64policy: invalid literal ipv4",
				"field",
				field.name,
				"value",
				field.value,
				"err",
				wrapErr,
			)

			return wrapErr
		}
	}

	if rule.PoolStart != "" && rule.PoolEnd != "" {
		startAddr, startErr := netip.ParseAddr(rule.PoolStart)
		endAddr, endErr := netip.ParseAddr(rule.PoolEnd)
		if startErr == nil && endErr == nil && startAddr.Compare(endAddr) > 0 {
			wrapErr := fmt.Errorf(
				"%w: pool-start %s exceeds pool-end %s",
				ErrInvalidRule,
				rule.PoolStart,
				rule.PoolEnd,
			)
			slog.Error(
				"nat64policy: inverted ipv4 pool",
				"start",
				rule.PoolStart,
				"end",
				rule.PoolEnd,
				"err",
				wrapErr,
			)

			return wrapErr
		}
	}

	return nil
}

func validateLiteralIPv4(raw string) error {
	addr, err := netip.ParseAddr(raw)
	if err != nil || !addr.Is4() {
		return ErrInvalidRule
	}

	return nil
}

func cloneUint16Ptr(value *uint16) *uint16 {
	if value == nil {
		return nil
	}

	copied := *value

	return &copied
}
