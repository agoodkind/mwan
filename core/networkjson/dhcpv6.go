package networkjson

import (
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"strings"

	"goodkind.io/mwan/core/interfaceintent"
)

var (
	errDHCPv6RequiresTrue     = errors.New("DHCPv6 acquisition requires ipv6/dhcp true")
	errDHCPv6RequestRequired  = errors.New("DHCPv6 client must request an address or prefix")
	errDHCPv6DelegationPrefix = errors.New("DHCPv6 delegation requires a prefix request")
	errDHCPv6InfoRequest      = errors.New(
		"without-ra information-request cannot acquire an IA_NA address or IA_PD prefix",
	)
	errDHCPv6WithoutRA        = errors.New("DHCPv6 acquisition requires without-ra no or solicit")
	errDHCPv6DUIDRequired     = errors.New("DHCPv6 acquisition requires a configured DUID")
	errDHCPv6AddrIAIDRequired = errors.New("DHCPv6 address request requires address IAID")
	errDHCPv6PrefIAIDRequired = errors.New("DHCPv6 prefix request requires prefix IAID")
	errDHCPv6DUIDTooShort     = errors.New("DUID is too short")
	errDHCPv6DUIDTooLong      = errors.New("DUID exceeds RFC 8415 maximum length")
	errDHCPv6DUIDUnknownType  = errors.New("unknown DUID type")
	errDHCPv6DUIDUUIDLength   = errors.New("DUID-UUID must be 18 bytes")
)

const (
	duidTypeLLT       = 1
	duidTypeEN        = 2
	duidTypeLL        = 3
	duidTypeUUID      = 4
	duidHeaderBytes   = 2
	duidLLTMinBytes   = 8
	duidENMinBytes    = 6
	duidLLMinBytes    = 4
	duidUUIDExactSize = 18
	duidMaxBytes      = 130
)

// ValidateOwnedDHCPv6 verifies DHCPv6 client settings shared by the loader
// and the published datastore tree.
//
// Interface validation and wanconfig projection call ValidateOwnedDHCPv6 for
// mwan-owned interfaces that configure DHCPv6 or prefix delegation. It
// rejects missing DUIDs, missing IAIDs, invalid without-ra modes, and
// malformed DUID hex strings.
//
// Example:
//
//	Link enwan0 requesting an IA_PD prefix without a prefix IAID fails
//	validation before DHCPv6 negotiation starts.
func ValidateOwnedDHCPv6(name string, intent *interfaceintent.IPv6) error {
	if intent == nil || intent.DHCP == nil || !*intent.DHCP {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6RequiresTrue)
	}

	delegation := intent.Delegation
	requestAddress := false
	requestPrefix := delegation != nil
	withoutRA := dhcpv6WithoutRA(intent)
	duid := ""
	var prefixIAID *uint32
	if delegation != nil {
		duid = delegation.DUID
		prefixIAID = delegation.IAID
	}

	client := intent.DHCPv6
	if client == nil {
		var emptyClient interfaceintent.DHCPv6
		client = &emptyClient
	}

	if client.RequestAddress != nil {
		requestAddress = *client.RequestAddress
	}

	if client.RequestPrefix != nil {
		requestPrefix = *client.RequestPrefix
	}

	if client.DUID != "" {
		duid = client.DUID
	}

	addressIAID := client.IANAIAID
	if client.IAPDIAID != nil {
		prefixIAID = client.IAPDIAID
	}

	if !requestAddress && !requestPrefix {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6RequestRequired)
	}

	if delegation != nil && !requestPrefix {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6DelegationPrefix)
	}

	if withoutRA == "information-request" {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6InfoRequest)
	}

	if withoutRA != "solicit" && withoutRA != "no" {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6WithoutRA)
	}

	if duid == "" {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6DUIDRequired)
	}

	if requestAddress && addressIAID == nil {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6AddrIAIDRequired)
	}

	if requestPrefix && prefixIAID == nil {
		return fmt.Errorf("interface %s: %w", name, errDHCPv6PrefIAIDRequired)
	}

	decoded, err := hex.DecodeString(strings.ReplaceAll(duid, ":", ""))
	if err != nil {
		slog.Warn("networkjson: DHCPv6 DUID invalid", "interface", name, "err", err)

		return fmt.Errorf("interface %s: invalid DHCPv6 DUID: %w", name, err)
	}

	if err := validateDHCPv6DUID(decoded); err != nil {
		slog.Warn("networkjson: DHCPv6 DUID invalid", "interface", name, "err", err)

		return fmt.Errorf("interface %s: invalid DHCPv6 DUID: %w", name, err)
	}

	return nil
}

func validateDHCPv6DUID(decoded []byte) error {
	if len(decoded) < duidHeaderBytes {
		return errDHCPv6DUIDTooShort
	}

	if len(decoded) > duidMaxBytes {
		return errDHCPv6DUIDTooLong
	}

	switch binary.BigEndian.Uint16(decoded[:duidHeaderBytes]) {
	case duidTypeLLT:
		if len(decoded) < duidLLTMinBytes {
			return errDHCPv6DUIDTooShort
		}
	case duidTypeEN:
		if len(decoded) < duidENMinBytes {
			return errDHCPv6DUIDTooShort
		}
	case duidTypeLL:
		if len(decoded) < duidLLMinBytes {
			return errDHCPv6DUIDTooShort
		}
	case duidTypeUUID:
		if len(decoded) != duidUUIDExactSize {
			return errDHCPv6DUIDUUIDLength
		}
	default:
		return errDHCPv6DUIDUnknownType
	}

	return nil
}

func dhcpv6WithoutRA(intent *interfaceintent.IPv6) string {
	if intent.DHCPv6 != nil && intent.DHCPv6.WithoutRA != "" {
		return intent.DHCPv6.WithoutRA
	}

	if intent.Delegation != nil {
		return intent.Delegation.WithoutRA
	}

	return ""
}
