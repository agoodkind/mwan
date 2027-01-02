//go:build linux

package telemetry

// Linux SIOCETHTOOL queries read physical wire counters, drops, link state,
// speed, FEC mode, ring parameters, and chip-wide dev_internal_queue_oob
// directly from the kernel socket ioctl interface without invoking ethtool.
//
// Example:
//
//	Input:  Linux interfaces p0 and p1 on PCI slot 0000:03:00
//	Output: per-port wire and drop stats plus one deduplicated ChipMetrics entry

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"log/slog"
	"math"
	"runtime"
	"strings"
	"unsafe"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/cardmetrics"
)

const (
	ethtoolCmdGRingParam    = 0x00000010
	ethtoolCmdGLink         = 0x0000000a
	ethtoolCmdGStrings      = 0x0000001b
	ethtoolCmdGStats        = 0x0000001d
	ethtoolCmdGSSetInfo     = 0x00000037
	ethtoolCmdGLinkSettings = 0x0000004c
	ethtoolCmdGFECParam     = 0x00000050

	ethtoolSSStats        = 1
	ethtoolGStringLen     = 32
	ethtoolLinkHeaderSize = 48
	ethtoolSpeedUnknown   = math.MaxUint32
	ethtoolMaxMaskWords   = 127
	ethtoolDuplexHalf     = 0
	ethtoolDuplexFull     = 1

	ethtoolFECNone  = 1 << 0
	ethtoolFECAuto  = 1 << 1
	ethtoolFECOff   = 1 << 2
	ethtoolFECRS    = 1 << 3
	ethtoolFECBaseR = 1 << 4
	ethtoolFECLLRS  = 1 << 5

	ethtoolMaskGroups        = 3
	uint32Bytes              = 4
	uint64Bytes              = 8
	ethtoolStatsHeaderBytes  = 8
	ethtoolStringsHeaderSize = 12
)

var errEthtoolUnsupported = errors.New("ethtool ioctl unsupported on interface")

type ethtoolIfreq struct {
	name [unix.IFNAMSIZ]byte
	data unsafe.Pointer
	pad  [16]byte
}

type ethtoolValue struct {
	cmd  uint32
	data uint32
}

type ethtoolRingParam struct {
	cmd               uint32
	rxMaxPending      uint32
	rxMiniMaxPending  uint32
	rxJumboMaxPending uint32
	txMaxPending      uint32
	rxPending         uint32
	rxMiniPending     uint32
	rxJumboPending    uint32
	txPending         uint32
}

type ethtoolFECParam struct {
	cmd       uint32
	activeFEC uint32
	fec       uint32
	reserved  uint32
}

type ethtoolSSetInfo struct {
	cmd      uint32
	reserved uint32
	ssetMask uint64
	data     [1]uint32
}

type ethtoolLinkSettingsHeader struct {
	cmd                uint32
	speed              uint32
	duplex             uint8
	port               uint8
	phyAddress         uint8
	autoneg            uint8
	mdioSupport        uint8
	ethTPMDX           uint8
	ethTPMDXCtrl       uint8
	linkModeMasksWords int8
	transceiver        uint8
	masterSlaveCfg     uint8
	masterSlaveState   uint8
	rateMatching       uint8
	reserved           [7]uint32
}

// CollectEthtool queries Linux SIOCETHTOOL ioctls for each target interface
// and deduplicates chip-wide dev_internal_queue_oob once per physical PCI slot.
//
// Example:
//
//	Input:  targets p0 (0000:03:00.0) and p1 (0000:03:00.1)
//	Output: two PortMetrics entries and one ChipMetrics entry for slot 0000:03:00
func CollectEthtool(
	ctx context.Context,
	targets []cardmetrics.HostPortTarget,
) ([]cardmetrics.PortMetrics, []cardmetrics.ChipMetrics, []string) {
	if len(targets) == 0 {
		return nil, nil, nil
	}

	sock, err := unix.Socket(unix.AF_INET, unix.SOCK_DGRAM|unix.SOCK_CLOEXEC, 0)
	if err != nil {
		slog.WarnContext(ctx, "cardmetrics: open ethtool socket failed", "err", err)

		return nil, nil, []string{"open ethtool socket: " + err.Error()}
	}

	defer func() { _ = unix.Close(sock) }()

	ports := make([]cardmetrics.PortMetrics, 0, len(targets))
	chipIndex := make(map[string]int)
	var chips []cardmetrics.ChipMetrics
	var warnings []string

	for _, target := range targets {
		if ctx.Err() != nil {
			break
		}

		port, chipOOB, hasOOB, portWarnings := readPortEthtool(sock, target)
		ports = append(ports, port)
		warnings = append(warnings, portWarnings...)

		if port.PCISlot != "" {
			idx, exists := chipIndex[port.PCISlot]
			if !exists {
				idx = len(chips)
				chipIndex[port.PCISlot] = idx
				var chip cardmetrics.ChipMetrics
				chip.PCISlot = port.PCISlot
				chip.PCIAddress = port.PCIAddress
				chips = append(chips, chip)
			}

			// Record dev_internal_queue_oob once per physical PCI chip.
			if hasOOB && !chips[idx].HasInternalQueueOOB {
				chips[idx].DevInternalQueueOOB = chipOOB
				chips[idx].HasInternalQueueOOB = true
			}
		}
	}

	return ports, chips, warnings
}

func readPortEthtool(
	sock int,
	target cardmetrics.HostPortTarget,
) (cardmetrics.PortMetrics, uint64, bool, []string) {
	var port cardmetrics.PortMetrics
	port.Name = target.Name
	port.Kind = target.Kind

	pciAddr := cardmetrics.ResolveInterfacePCIAddress("/sys/class/net", target.Name)
	if pciAddr == "" && target.DPDKDevArgs != "" {
		pciAddr = cardmetrics.ParseDPDKPCIAddress(target.DPDKDevArgs)
	}

	if pciAddr != "" {
		port.PCIAddress = pciAddr
		port.PCISlot = cardmetrics.PCISlotFromAddress(pciAddr)
	}

	var warnings []string
	var chipOOB uint64
	var hasOOB bool

	if link, err := ioctlEthtoolLink(sock, target.Name); err == nil {
		port.LinkDetected = new(link)
	} else if !errors.Is(err, errEthtoolUnsupported) {
		warnings = append(warnings, fmt.Sprintf("ethtool link %s: %v", target.Name, err))
	}

	if speed, duplex, err := ioctlEthtoolLinkSettings(sock, target.Name); err == nil {
		if speed != ethtoolSpeedUnknown {
			port.SpeedMbps = new(speed)
		}

		port.Duplex = duplex
	}

	if fec, err := ioctlEthtoolFEC(sock, target.Name); err == nil && fec != "" {
		port.FECMode = fec
	}

	if ring, err := ioctlEthtoolRing(sock, target.Name); err == nil {
		port.RXRingPending = new(ring.rxPending)
		port.RXRingMax = new(ring.rxMaxPending)
		port.TXRingPending = new(ring.txPending)
		port.TXRingMax = new(ring.txMaxPending)
	}

	names, values, err := ioctlEthtoolStats(sock, target.Name)
	if err == nil {
		parsed := cardmetrics.ParseEthtoolStats(names, values)
		port.RXPacketsPhy = parsed.RXPacketsPhy
		port.HasPhysicalRX = parsed.HasPhysicalRX
		port.TXPacketsPhy = parsed.TXPacketsPhy
		port.RXBytesPhy = parsed.RXBytesPhy
		port.TXBytesPhy = parsed.TXBytesPhy
		port.RXDiscardsPhy = parsed.RXDiscardsPhy
		port.TXDiscardsPhy = parsed.TXDiscardsPhy
		port.RXOutOfBuffer = parsed.RXOutOfBuffer
		port.RXSteerMissedPackets = parsed.RXSteerMissedPackets
		port.TXQueueDrops = parsed.TXQueueDrops
		port.OversizeDrops = parsed.OversizeDrops
		port.RXPauseCtrlPhy = parsed.RXPauseCtrlPhy
		port.TXPauseCtrlPhy = parsed.TXPauseCtrlPhy
		port.RXMACControlPhy = parsed.RXMACControlPhy
		port.TXMACControlPhy = parsed.TXMACControlPhy
		chipOOB = parsed.DevInternalQueueOOB
		hasOOB = parsed.HasInternalQueueOOB
	} else if !errors.Is(err, errEthtoolUnsupported) {
		warnings = append(warnings, fmt.Sprintf("ethtool stats %s: %v", target.Name, err))
	}

	return port, chipOOB, hasOOB, warnings
}

func runEthtoolIoctl(sock int, ifname string, payload unsafe.Pointer) error {
	var req ethtoolIfreq
	copy(req.name[:unix.IFNAMSIZ-1], ifname)
	req.data = payload

	_, _, errno := unix.Syscall(
		unix.SYS_IOCTL,
		uintptr(sock),
		unix.SIOCETHTOOL,
		uintptr(unsafe.Pointer(&req)),
	)
	runtime.KeepAlive(req)
	if errno != 0 {
		if isUnsupportedIoctl(errno) {
			return errEthtoolUnsupported
		}

		slog.Warn("cardmetrics: ethtool ioctl failed", "interface", ifname, "err", errno)

		return fmt.Errorf("ethtool ioctl %s: %w", ifname, errno)
	}

	return nil
}

func ioctlEthtoolLink(sock int, ifname string) (bool, error) {
	var val ethtoolValue
	val.cmd = ethtoolCmdGLink
	err := runEthtoolIoctl(sock, ifname, unsafe.Pointer(&val))
	runtime.KeepAlive(&val)
	if err != nil {
		return false, err
	}

	return val.data != 0, nil
}

func ioctlEthtoolRing(sock int, ifname string) (ethtoolRingParam, error) {
	var ring ethtoolRingParam
	ring.cmd = ethtoolCmdGRingParam
	err := runEthtoolIoctl(sock, ifname, unsafe.Pointer(&ring))
	runtime.KeepAlive(&ring)

	return ring, err
}

func ioctlEthtoolFEC(sock int, ifname string) (string, error) {
	var param ethtoolFECParam
	param.cmd = ethtoolCmdGFECParam
	err := runEthtoolIoctl(sock, ifname, unsafe.Pointer(&param))
	runtime.KeepAlive(&param)
	if err != nil {
		return "", err
	}

	return formatFECMode(param.activeFEC), nil
}

func formatFECMode(mask uint32) string {
	switch {
	case mask&ethtoolFECRS != 0:
		return "rs"
	case mask&ethtoolFECBaseR != 0:
		return "baser"
	case mask&ethtoolFECLLRS != 0:
		return "llrs"
	case mask&ethtoolFECOff != 0:
		return "off"
	case mask&ethtoolFECAuto != 0:
		return "auto"
	case mask&ethtoolFECNone != 0:
		return "none"
	default:
		return ""
	}
}

func ioctlEthtoolLinkSettings(sock int, ifname string) (uint32, string, error) {
	var probe ethtoolLinkSettingsHeader
	probe.cmd = ethtoolCmdGLinkSettings
	err := runEthtoolIoctl(sock, ifname, unsafe.Pointer(&probe))
	runtime.KeepAlive(&probe)
	if err != nil {
		return ethtoolSpeedUnknown, "", err
	}

	nwords := int(-probe.linkModeMasksWords)
	if nwords <= 0 || nwords > ethtoolMaxMaskWords {
		return probe.speed, formatDuplex(probe.duplex), nil
	}

	buf := make([]byte, ethtoolLinkHeaderSize+ethtoolMaskGroups*nwords*uint32Bytes)
	binary.NativeEndian.PutUint32(buf[0:4], ethtoolCmdGLinkSettings)
	buf[15] = byte(int8(nwords))

	err = runEthtoolIoctl(sock, ifname, unsafe.Pointer(unsafe.SliceData(buf)))
	runtime.KeepAlive(buf)
	if err != nil {
		return ethtoolSpeedUnknown, "", err
	}

	speed := binary.NativeEndian.Uint32(buf[4:8])
	duplex := formatDuplex(buf[8])

	return speed, duplex, nil
}

func formatDuplex(code uint8) string {
	switch code {
	case ethtoolDuplexHalf:
		return "half"
	case ethtoolDuplexFull:
		return "full"
	default:
		return ""
	}
}

func ioctlEthtoolStats(sock int, ifname string) ([]string, []uint64, error) {
	var info ethtoolSSetInfo
	info.cmd = ethtoolCmdGSSetInfo
	info.ssetMask = 1 << ethtoolSSStats
	err := runEthtoolIoctl(sock, ifname, unsafe.Pointer(&info))
	runtime.KeepAlive(&info)
	if err != nil {
		return nil, nil, err
	}

	if info.ssetMask&(1<<ethtoolSSStats) == 0 || info.data[0] == 0 {
		return nil, nil, nil
	}

	count32 := info.data[0]
	count := int(count32)
	strBuf := make([]byte, ethtoolStringsHeaderSize+count*ethtoolGStringLen)
	binary.NativeEndian.PutUint32(strBuf[0:4], ethtoolCmdGStrings)
	binary.NativeEndian.PutUint32(strBuf[4:8], ethtoolSSStats)
	binary.NativeEndian.PutUint32(strBuf[8:12], count32)

	err = runEthtoolIoctl(sock, ifname, unsafe.Pointer(unsafe.SliceData(strBuf)))
	runtime.KeepAlive(strBuf)
	if err != nil {
		return nil, nil, err
	}

	statBuf := make([]byte, ethtoolStatsHeaderBytes+count*uint64Bytes)
	binary.NativeEndian.PutUint32(statBuf[0:4], ethtoolCmdGStats)
	binary.NativeEndian.PutUint32(statBuf[4:8], count32)

	err = runEthtoolIoctl(sock, ifname, unsafe.Pointer(unsafe.SliceData(statBuf)))
	runtime.KeepAlive(statBuf)
	if err != nil {
		return nil, nil, err
	}

	names := make([]string, count)
	values := make([]uint64, count)

	for i := range count {
		strStart := ethtoolStringsHeaderSize + i*ethtoolGStringLen
		rawName := strBuf[strStart : strStart+ethtoolGStringLen]
		names[i] = strings.TrimRight(string(rawName), "\x00")
		valStart := ethtoolStatsHeaderBytes + i*uint64Bytes
		values[i] = binary.NativeEndian.Uint64(statBuf[valStart : valStart+uint64Bytes])
	}

	return names, values, nil
}

func isUnsupportedIoctl(err error) bool {
	return errors.Is(err, unix.EOPNOTSUPP) ||
		errors.Is(err, unix.ENODEV) ||
		errors.Is(err, unix.ENOENT)
}
