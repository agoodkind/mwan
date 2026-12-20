//go:build linux && protocol

package protocol_test

import (
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"testing"
	"time"

	"golang.org/x/sys/unix"
)

// SO_TIMESTAMPNS_NEW uses two native-endian 64-bit values.
const dhcpv6TimerTimespecSize = 16

func enableDHCPv6TimerTimestamps(t *testing.T, listener *net.UDPConn) {
	t.Helper()
	raw, err := listener.SyscallConn()
	if err != nil {
		t.Fatalf("open DHCPv6 timer socket control: %v", err)
	}
	var optionErr error
	if err := raw.Control(func(fd uintptr) {
		optionErr = unix.SetsockoptInt(int(fd), unix.SOL_SOCKET, unix.SO_TIMESTAMPNS_NEW, 1)
	}); err != nil {
		t.Fatalf("control DHCPv6 timer socket: %v", err)
	}
	if optionErr != nil {
		t.Fatalf("enable DHCPv6 timer kernel receive timestamps: %v", optionErr)
	}
}

func dhcpv6TimerReceiveTimestamp(control []byte, flags int) (time.Time, error) {
	if flags&(unix.MSG_TRUNC|unix.MSG_CTRUNC) != 0 {
		return time.Time{}, errors.New("DHCPv6 timer datagram or timestamp was truncated")
	}
	messages, err := unix.ParseSocketControlMessage(control)
	if err != nil {
		return time.Time{}, fmt.Errorf("parse DHCPv6 timer socket metadata: %w", err)
	}
	for _, message := range messages {
		if message.Header.Level != unix.SOL_SOCKET || message.Header.Type != unix.SO_TIMESTAMPNS_NEW {
			continue
		}
		if len(message.Data) != dhcpv6TimerTimespecSize {
			return time.Time{}, fmt.Errorf("invalid DHCPv6 timer receive timestamp size: %d", len(message.Data))
		}
		seconds := int64(binary.NativeEndian.Uint64(message.Data[:8]))
		nanoseconds := int64(binary.NativeEndian.Uint64(message.Data[8:]))
		if seconds <= 0 || nanoseconds < 0 || nanoseconds >= int64(time.Second) {
			return time.Time{}, fmt.Errorf("invalid DHCPv6 timer receive timestamp: seconds=%d nanoseconds=%d", seconds, nanoseconds)
		}
		return time.Unix(seconds, nanoseconds).UTC(), nil
	}
	return time.Time{}, errors.New("DHCPv6 timer datagram lacks a kernel receive timestamp")
}
