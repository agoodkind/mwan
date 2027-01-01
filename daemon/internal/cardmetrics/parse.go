package cardmetrics

// Pure parsers for Linux ethtool statistics and PCI device addresses map raw
// kernel stat tables and sysfs paths into structured port and chip counters.
//
// Example:
//
//	Input:  PCI addresses 0000:03:00.0 and 0000:03:00.1 on one BlueField-2 card
//	Output: single chip slot 0000:03:00 with dev_internal_queue_oob recorded once

import (
	"path/filepath"
	"regexp"
	"strings"
)

type ethtoolStatKey string

const (
	statRXPacketsPhy         ethtoolStatKey = "rx_packets_phy"
	statTXPacketsPhy         ethtoolStatKey = "tx_packets_phy"
	statRXBytesPhy           ethtoolStatKey = "rx_bytes_phy"
	statTXBytesPhy           ethtoolStatKey = "tx_bytes_phy"
	statRXPackets            ethtoolStatKey = "rx_packets"
	statTXPackets            ethtoolStatKey = "tx_packets"
	statRXBytes              ethtoolStatKey = "rx_bytes"
	statTXBytes              ethtoolStatKey = "tx_bytes"
	statRXDiscardsPhy        ethtoolStatKey = "rx_discards_phy"
	statTXDiscardsPhy        ethtoolStatKey = "tx_discards_phy"
	statRXOutOfBuffer        ethtoolStatKey = "rx_out_of_buffer"
	statRXSteerMissedPackets ethtoolStatKey = "rx_steer_missed_packets"
	statRXOversizePhy        ethtoolStatKey = "rx_oversize_pkts_phy"
	statRXOversizeBuffer     ethtoolStatKey = "rx_oversize_pkts_buffer"
	statRXPauseCtrlPhy       ethtoolStatKey = "rx_pause_ctrl_phy"
	statTXPauseCtrlPhy       ethtoolStatKey = "tx_pause_ctrl_phy"
	statRXMACControlPhy      ethtoolStatKey = "rx_mac_control_phy"
	statTXMACControlPhy      ethtoolStatKey = "tx_mac_control_phy"
	statDevInternalQueueOOB  ethtoolStatKey = "dev_internal_queue_oob"
	statTXQueueDropped       ethtoolStatKey = "tx_queue_dropped"
)

var pciAddressPattern = regexp.MustCompile(
	`(?i)^[[:xdigit:]]{4}:[[:xdigit:]]{2}:[01][[:xdigit:]]\.[0-7]$`,
)

// EthtoolStatCounters holds structured NIC and chip-wide counters extracted
// from an ethtool -S name/value table.
type EthtoolStatCounters struct {
	HasPhysicalRX        bool
	RXPacketsPhy         uint64
	TXPacketsPhy         uint64
	RXBytesPhy           uint64
	TXBytesPhy           uint64
	RXDiscardsPhy        uint64
	TXDiscardsPhy        uint64
	RXOutOfBuffer        uint64
	RXSteerMissedPackets uint64
	TXQueueDrops         uint64
	OversizeDrops        uint64
	RXPauseCtrlPhy       uint64
	TXPauseCtrlPhy       uint64
	RXMACControlPhy      uint64
	TXMACControlPhy      uint64
	DevInternalQueueOOB  uint64
	HasInternalQueueOOB  bool
}

type ethtoolPhyFallback struct {
	rxSoft        uint64
	txSoft        uint64
	rxBytesSoft   uint64
	txBytesSoft   uint64
	hasRXPhy      bool
	hasTXPhy      bool
	hasRXBytesPhy bool
	hasTXBytesPhy bool
}

// ParseEthtoolStats maps paired ethtool statistic names and uint64 values into
// structured port and chip counters.
//
// Physical ports prefer rx_packets_phy and tx_packets_phy; local Sub-Function
// interfaces without phy counters fall back to rx_packets, tx_packets,
// rx_bytes, and tx_bytes.
//
// Example:
//
//	Input:  names ["rx_packets_phy", "dev_internal_queue_oob"], values [100, 4]
//	Output: EthtoolStatCounters with RXPacketsPhy 100 and DevInternalQueueOOB 4
func ParseEthtoolStats(names []string, values []uint64) EthtoolStatCounters {
	var out EthtoolStatCounters
	var fallback ethtoolPhyFallback

	limit := min(len(names), len(values))
	for i := range limit {
		applyEthtoolStat(&out, &fallback, strings.TrimSpace(names[i]), values[i])
	}

	out.HasPhysicalRX = fallback.hasRXPhy
	if !fallback.hasRXPhy {
		out.RXPacketsPhy = fallback.rxSoft
	}

	if !fallback.hasTXPhy {
		out.TXPacketsPhy = fallback.txSoft
	}

	if !fallback.hasRXBytesPhy {
		out.RXBytesPhy = fallback.rxBytesSoft
	}

	if !fallback.hasTXBytesPhy {
		out.TXBytesPhy = fallback.txBytesSoft
	}

	return out
}

func applyEthtoolStat(
	out *EthtoolStatCounters,
	fallback *ethtoolPhyFallback,
	name string,
	value uint64,
) {
	switch ethtoolStatKey(name) {
	case statRXPacketsPhy:
		out.RXPacketsPhy = value
		fallback.hasRXPhy = true
	case statTXPacketsPhy:
		out.TXPacketsPhy = value
		fallback.hasTXPhy = true
	case statRXBytesPhy:
		out.RXBytesPhy = value
		fallback.hasRXBytesPhy = true
	case statTXBytesPhy:
		out.TXBytesPhy = value
		fallback.hasTXBytesPhy = true
	case statRXPackets:
		fallback.rxSoft = value
	case statTXPackets:
		fallback.txSoft = value
	case statRXBytes:
		fallback.rxBytesSoft = value
	case statTXBytes:
		fallback.txBytesSoft = value
	case statRXDiscardsPhy:
		out.RXDiscardsPhy = value
	case statTXDiscardsPhy:
		out.TXDiscardsPhy = value
	case statRXOutOfBuffer:
		out.RXOutOfBuffer = value
	case statRXSteerMissedPackets:
		out.RXSteerMissedPackets = value
	case statRXOversizePhy, statRXOversizeBuffer:
		out.OversizeDrops += value
	case statRXPauseCtrlPhy:
		out.RXPauseCtrlPhy = value
	case statTXPauseCtrlPhy:
		out.TXPauseCtrlPhy = value
	case statRXMACControlPhy:
		out.RXMACControlPhy = value
	case statTXMACControlPhy:
		out.TXMACControlPhy = value
	case statDevInternalQueueOOB:
		out.DevInternalQueueOOB = value
		out.HasInternalQueueOOB = true
	case statTXQueueDropped:
		out.TXQueueDrops += value
	default:
		if strings.HasPrefix(name, "tx") && strings.HasSuffix(name, "_dropped") {
			out.TXQueueDrops += value
		}
	}
}

// PCISlotFromAddress drops the PCI function suffix from a normalized domain,
// bus, device, and function address so multi-port cards share one chip slot.
//
// Example:
//
//	Input:  "0000:03:00.1"
//	Output: "0000:03:00"
func PCISlotFromAddress(address string) string {
	normalized := strings.ToLower(strings.TrimSpace(address))
	slot, _, found := strings.Cut(normalized, ".")
	if !found {
		return normalized
	}

	return slot
}

// ResolveInterfacePCIAddress walks the sysfs device symlink for an interface
// name under sysClassNet and returns its lowercase PCI address when present.
//
// Example:
//
//	Input:  sysClassNet "/sys/class/net", name "p0" symlinked to 0000:03:00.0
//	Output: "0000:03:00.0"
func ResolveInterfacePCIAddress(sysClassNet, name string) string {
	if !filepath.IsLocal(name) || filepath.Base(name) != name || name == "." {
		return ""
	}

	device, err := filepath.EvalSymlinks(filepath.Join(sysClassNet, name, "device"))
	if err != nil {
		return ""
	}

	for path := device; path != filepath.Dir(path); path = filepath.Dir(path) {
		if address := filepath.Base(path); pciAddressPattern.MatchString(address) {
			return strings.ToLower(address)
		}
	}

	return ""
}

// ParseDPDKPCIAddress extracts a normalized lowercase PCI address from a
// DPDK dpdk-devargs string such as "0000:03:00.0,representor=[0]".
//
// Example:
//
//	Input:  "bus=pci,addr=03:00.1/representor=[1]"
//	Output: "0000:03:00.1"
func ParseDPDKPCIAddress(arguments string) string {
	bus, _, _ := strings.Cut(arguments, "/")
	address, options, _ := strings.Cut(bus, ",")
	if address == "bus=pci" {
		address = ""

		for option := range strings.SplitSeq(options, ",") {
			if candidate, found := strings.CutPrefix(option, "addr="); found {
				address = candidate

				break
			}
		}
	}

	address = strings.TrimPrefix(address, "pci:")
	if strings.Count(address, ":") == 1 {
		address = "0000:" + address
	}

	if !pciAddressPattern.MatchString(address) {
		return ""
	}

	return strings.ToLower(address)
}
