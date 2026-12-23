//go:build linux

package host

// Pure-Go Linux SIOCETHTOOL ioctl and netlink statistics implementation.
//
// Example:
//
//	ReadLink("probe", "nic0") issues ETHTOOL_GLINK and ETHTOOL_GSET ioctls
//	inside namespace "probe" to verify link carrier and speed without cgo.

import (
	"fmt"
	"log/slog"
	"unsafe"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
)

const (
	ethtoolGSet  = 0x00000001
	ethtoolGLink = 0x0000000a
	ifNameSize   = 16
	speedShift16 = 16
)

type ifreq struct {
	name [ifNameSize]byte
	data uintptr
}

type ethtoolValue struct {
	cmd  uint32
	data uint32
}

type ethtoolCmd struct {
	cmd           uint32
	supported     uint32
	advertising   uint32
	speed         uint16
	duplex        uint8
	port          uint8
	phyAddress    uint8
	transceiver   uint8
	autoneg       uint8
	mdioSupport   uint8
	maxtxpkt      uint32
	maxrxpkt      uint32
	speedHi       uint16
	ethTpMdix     uint8
	ethTpMdixCtrl uint8
	lpAdvertising uint32
	reserved      [2]uint32
}

// ReadLink queries SIOCETHTOOL ETHTOOL_GLINK and
// ETHTOOL_GSET inside namespace nsName for iface.
//
// Callstack: harness > preflight > [host]
//
// Called by:
//
//	RunPreflight (harness/preflight.go)
//
// What it does:
//  1. Switches into nsName and opens a datagram socket.
//  2. Queries carrier state via ETHTOOL_GLINK.
//  3. Queries negotiated speed via ETHTOOL_GSET.
//
// Example:
//
//	A 25G link up on nic0 returns LinkUp=true and
//	SpeedMbps=25000.
func ReadLink(nsName string, iface string) (LinkInfo, error) {
	var info LinkInfo
	err := runInNamespace(
		nsName,
		func() error {
			sockFD, sockErr := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM, 0)
			if sockErr != nil {
				slog.Error("open ethtool ioctl socket failed", "err", sockErr)

				return fmt.Errorf("open ethtool socket: %w", sockErr)
			}

			defer func() { _ = unix.Close(sockFD) }()

			var linkVal ethtoolValue
			linkVal.cmd = ethtoolGLink
			if ioctlErr := ioctlEthtool(
				sockFD,
				iface,
				uintptr(unsafe.Pointer(&linkVal)),
			); ioctlErr != nil {
				return fmt.Errorf("ETHTOOL_GLINK %s: %w", iface, ioctlErr)
			}

			info.LinkUp = linkVal.data != 0

			var cmd ethtoolCmd
			cmd.cmd = ethtoolGSet
			if ioctlErr := ioctlEthtool(
				sockFD,
				iface,
				uintptr(unsafe.Pointer(&cmd)),
			); ioctlErr != nil {
				return fmt.Errorf("ETHTOOL_GSET %s: %w", iface, ioctlErr)
			}

			speed := (uint32(cmd.speedHi) << speedShift16) | uint32(cmd.speed)
			info.SpeedMbps = int(speed)

			return nil
		},
	)
	if err != nil {
		return LinkInfo{}, fmt.Errorf("read link %s in %s: %w", iface, nsName, err)
	}

	return info, nil
}

// ReadPortStats reads RX/TX packet and drop counters
// for iface inside namespace nsName via netlink.
//
// Callstack: harness > preflight > [host]
//
// Called by:
//
//	readFreshLoadHostCounters (harness/executor.go)
//
// What it does:
//  1. Opens a netlink handle in nsName.
//  2. Reads LinkStatistics for iface and marks
//     HasData=true when statistics are present.
//
// Example:
//
//	PortStats{
//	  RxPackets: 1000, TxPackets: 1000,
//	  RxDropped: 0, TxDropped: 0, HasData: true,
//	}
func ReadPortStats(nsName string, iface string) (PortStats, error) {
	nsHandle, err := netns.GetFromName(nsName)
	if err != nil {
		slog.Error("open netns for port stats failed", "ns", nsName, "err", err)

		return PortStats{}, fmt.Errorf("open namespace %s: %w", nsName, err)
	}

	defer func() { _ = nsHandle.Close() }()

	handle, err := netlink.NewHandleAt(nsHandle)
	if err != nil {
		slog.Error("open netlink handle for port stats failed", "ns", nsName, "err", err)

		return PortStats{}, fmt.Errorf("netlink handle in %s: %w", nsName, err)
	}

	defer handle.Close()

	link, err := handle.LinkByName(iface)
	if err != nil {
		slog.Error("lookup link for port stats failed", "ns", nsName, "iface", iface, "err", err)

		return PortStats{}, fmt.Errorf("lookup link %s in %s: %w", iface, nsName, err)
	}

	stats := link.Attrs().Statistics
	if stats == nil {
		return PortStats{
			RxPackets: 0,
			TxPackets: 0,
			RxDropped: 0,
			TxDropped: 0,
			HasData:   false,
		}, nil
	}

	return PortStats{
		RxPackets: stats.RxPackets,
		TxPackets: stats.TxPackets,
		RxDropped: stats.RxDropped,
		TxDropped: stats.TxDropped,
		HasData:   true,
	}, nil
}

func ioctlEthtool(sockFD int, iface string, dataPtr uintptr) error {
	var req ifreq
	copy(req.name[:ifNameSize-1], iface)
	req.data = dataPtr

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(sockFD),
		uintptr(unix.SIOCETHTOOL),
		uintptr(unsafe.Pointer(&req)),
	)
	if errno != 0 {
		slog.Error("SIOCETHTOOL ioctl failed", "iface", iface, "err", errno)

		return fmt.Errorf("SIOCETHTOOL %s: %w", iface, errno)
	}

	return nil
}
