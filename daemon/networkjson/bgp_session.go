package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/config"
)

var (
	errBGPSessionRequiresIPv6 = errors.New("a bgp-session requires an ipv6 family")
	errBGPAddrFamilyMismatch  = errors.New("use different address families")
)

type bgpSessionWire struct {
	Name                string          `json:"name"`
	PeerAddress         string          `json:"peer-address"`
	PeerPort            uint16          `json:"peer-port"`
	LocalAddress        string          `json:"local-address"`
	LocalAS             uint32          `json:"local-as"`
	RemoteAS            uint32          `json:"remote-as"`
	Families            []string        `json:"family"`
	MultihopTTL         uint8           `json:"multihop-ttl"`
	Keepalive           uint16          `json:"keepalive"`
	Hold                uint16          `json:"hold"`
	ConnectRetry        uint16          `json:"connect-retry"`
	GracefulRestartTime uint16          `json:"graceful-restart-time"`
	BFD                 *bgpsession.BFD `json:"bfd"`
	RouteMetric         uint32          `json:"route-metric"`
	Import              []bgpImportWire `json:"import"`
	Export              []bgpExportWire `json:"export"`
}

func buildBGPSessions(label string, entry ifaceEntry) ([]config.BGPSession, error) {
	wires := entry.WAN.BGPSessions
	if len(wires) == 0 {
		return nil, nil
	}

	if entry.IPv6 == nil {
		slog.Error(
			"networkjson: bgp-session requires ipv6 family",
			"interface",
			label,
			"err",
			errBGPSessionRequiresIPv6,
		)

		return nil, fmt.Errorf("%s: %w", label, errBGPSessionRequiresIPv6)
	}

	sessions := make([]config.BGPSession, 0, len(wires))
	for _, wire := range wires {
		session, err := buildBGPSession(label+" bgp-session "+wire.Name, wire)
		if err != nil {
			return nil, err
		}

		sessions = append(sessions, session)
	}

	return sessions, nil
}

func buildBGPSession(label string, wire bgpSessionWire) (config.BGPSession, error) {
	var none config.BGPSession
	session := bgpsession.Config{
		Name:                   wire.Name,
		RouterID:               netip.Addr{},
		Families:               nil,
		LocalASN:               wire.LocalAS,
		RemoteASN:              wire.RemoteAS,
		PeerAddress:            netip.Addr{},
		PeerPort:               wire.PeerPort,
		LocalAddress:           netip.Addr{},
		Interface:              "",
		MultihopTTL:            wire.MultihopTTL,
		KeepaliveSeconds:       uint32(wire.Keepalive),
		HoldSeconds:            uint32(wire.Hold),
		ConnectRetrySeconds:    uint32(wire.ConnectRetry),
		GracefulRestartSeconds: uint32(wire.GracefulRestartTime),
		BFD:                    wire.BFD,
		Import:                 nil,
		Export:                 nil,
		Tables:                 nil,
		RouteMetric:            wire.RouteMetric,
	}
	if err := setBGPSessionPeers(label, wire, &session); err != nil {
		return none, err
	}

	session.Families = buildBGPFamilies(wire.Families)
	importRules, err := buildBGPImports(label, wire.Import)
	if err != nil {
		return none, err
	}

	session.Import = importRules
	exportRules, backupFor, err := buildBGPExports(label, wire.Export)
	if err != nil {
		return none, err
	}

	session.Export = exportRules
	validated, err := bgpsession.Validated(session)
	if err != nil {
		slog.Error("networkjson: bgp-session invalid", "session", label, "err", err)

		return none, fmt.Errorf("%s: %w", label, err)
	}

	return config.BGPSession{Session: validated, BackupFor: backupFor}, nil
}

func setBGPSessionPeers(label string, wire bgpSessionWire, session *bgpsession.Config) error {
	peer, err := parseAddress(label, "peer-address", wire.PeerAddress)
	if err != nil {
		return err
	}

	session.PeerAddress = peer

	if wire.LocalAddress != "" {
		local, err := parseAddress(label, "local-address", wire.LocalAddress)
		if err != nil {
			return err
		}

		if local.Is4() != peer.Is4() {
			slog.Warn(
				"networkjson: bgp-session address family mismatch",
				"session",
				label,
				"local",
				local,
				"peer",
				peer,
			)

			return fmt.Errorf(
				"%s: local-address %s and peer-address %s %w",
				label,
				local,
				peer,
				errBGPAddrFamilyMismatch,
			)
		}

		session.LocalAddress = local
	}

	return nil
}

func buildBGPFamilies(raws []string) []bgpsession.Family {
	families := make([]bgpsession.Family, 0, len(raws))
	for _, raw := range raws {
		if family, known := bgpsession.ParseFamily(raw); known {
			families = append(families, family)
		}
	}

	return families
}
