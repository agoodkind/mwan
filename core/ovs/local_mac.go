package ovs

import (
	"errors"
	"net"
	"strings"

	"goodkind.io/mwan/core/wanstate"
)

const localMAC leaseKind = "local-mac"

const ethernetMACLen = 6

var errLocalMACMissing = errors.New("connection lacks a resolved local hardware address")

type lookupLocalMACFunc func(ifaceName string) (net.HardwareAddr, error)

func isUsableHardwareAddr(mac net.HardwareAddr) bool {
	if len(mac) != ethernetMACLen {
		return false
	}

	for _, octet := range mac {
		if octet != 0 {
			return true
		}
	}

	return false
}

func connectionInterfaceName(conn wanstate.ConnectionState) string {
	if conn.ActualName != "" {
		return conn.ActualName
	}

	return conn.ConfiguredName
}

func (v leaseValues) localMAC(connectionID string) (string, error) {
	reference := string(localMAC) + ":" + connectionID

	conn, exists := v.connections[connectionID]
	if !exists {
		return "", unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     "",
			state:      LiveValuePending,
			omitReason: OmitReasonNoLocalMAC,
			reason:     errLocalMACMissing,
		}
	}

	ifaceName := connectionInterfaceName(conn)
	if ifaceName == "" || v.lookupLocalMAC == nil {
		return "", unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     "",
			state:      LiveValuePending,
			omitReason: OmitReasonNoLocalMAC,
			reason:     errLocalMACMissing,
		}
	}

	hwAddr, err := v.lookupLocalMAC(ifaceName)
	if err != nil || !isUsableHardwareAddr(hwAddr) {
		return "", unavailableLeaseError{
			reference:  reference,
			connection: connectionID,
			family:     "",
			state:      LiveValuePending,
			omitReason: OmitReasonNoLocalMAC,
			reason:     errLocalMACMissing,
		}
	}

	return strings.ToLower(hwAddr.String()), nil
}

func (v leaseValues) resolveLocalMACState(connectionID string) resolvedMAC {
	mac, err := v.localMAC(connectionID)
	if err == nil {
		return resolvedMAC{state: LiveValueKnown, ambiguous: false, mac: mac}
	}

	if unavailable, ok := errors.AsType[unavailableLeaseError](err); ok {
		return resolvedMAC{
			state:     unavailable.state,
			ambiguous: false,
			mac:       "",
		}
	}

	return resolvedMAC{
		state:     LiveValuePending,
		ambiguous: false,
		mac:       "",
	}
}
