package networkjson

import (
	"errors"
	"fmt"
	"log/slog"
	"net/netip"

	"goodkind.io/mwan/daemon/internal/bgpsession"
	"goodkind.io/mwan/daemon/internal/config"
)

const defaultBGPPeerPort = 179

var (
	errBFDListener            = errors.New("BGP sessions cannot share BFD listener ports")
	errBGPSessionRequiresIPv6 = errors.New("a bgp-session requires an ipv6 family")
	errBGPSessionNameRequired = errors.New("bgp-session name is required")
	errBGPSessionNameDup      = errors.New("is duplicated")
	errBGPRouteMetricRequired = errors.New("route-metric is required")
	errBGPRouteMetricCollide  = errors.New("collides with the kernel default metric")
	errBGPPeerAddrRequired    = errors.New("peer-address is required")
	errBGPAddrFamilyMismatch  = errors.New("use different address families")
	errBGPRequiredNumber      = errors.New("is required")
	errBGPZeroNumber          = errors.New("must not be 0")
	errBGPMultihopTTLRange    = errors.New("multihop-ttl must be between 1 and 255")
	errBGPFamilyUnsupported   = errors.New("unsupported BGP family")
	errBGPHoldRequired        = errors.New("hold is required")
	errBGPKeepaliveRequired   = errors.New("keepalive is required")
	errBGPHoldRange           = errors.New("must be 0 or between")
	errBGPHoldDisabled        = errors.New(
		"hold 0 disables the hold timer, and the embedded speaker cannot disable it",
	)
	errBGPKeepaliveTooHigh   = errors.New("must be below hold")
	errBGPConnectRetryMin    = errors.New("must be at least")
	errBGPGracefulRestartRng = errors.New("must be between 1 and")
)

type bgpSessionWire struct {
	Name                string          `json:"name"`
	PeerAddress         string          `json:"peer-address"`
	PeerPort            *uint16         `json:"peer-port"`
	LocalAddress        string          `json:"local-address"`
	LocalAS             *uint32         `json:"local-as"`
	RemoteAS            *uint32         `json:"remote-as"`
	Families            []string        `json:"family"`
	MultihopTTL         *uint8          `json:"multihop-ttl"`
	Keepalive           *uint16         `json:"keepalive"`
	Hold                *uint16         `json:"hold"`
	ConnectRetry        *uint16         `json:"connect-retry"`
	GracefulRestartTime *uint16         `json:"graceful-restart-time"`
	BFD                 *bgpsession.BFD `json:"bfd"`
	RouteMetric         *uint32         `json:"route-metric"`
	Import              []bgpImportWire `json:"import"`
	Export              []bgpExportWire `json:"export"`
}

func buildBGPSessions(label string, entry ifaceEntry) ([]config.BGPSession, error) {
	wires := entry.WAN.BGPSessions
	if len(wires) == 0 {
		return nil, nil
	}

	if entry.IPv6 == nil {
		return nil, fmt.Errorf("%s: %w", label, errBGPSessionRequiresIPv6)
	}

	sessions := make([]config.BGPSession, 0, len(wires))

	var bfdSession string

	names := make(map[string]bool, len(wires))
	for _, wire := range wires {
		if wire.Name == "" {
			return nil, fmt.Errorf("%s: %w", label, errBGPSessionNameRequired)
		}

		if names[wire.Name] {
			return nil, fmt.Errorf(
				"%s: bgp-session name %q %w",
				label,
				wire.Name,
				errBGPSessionNameDup,
			)
		}

		if wire.BFD != nil {
			if bfdSession != "" {
				slog.Error("BFD listener conflict", "interface", entry.Name, "err", errBFDListener)

				return nil, fmt.Errorf(
					"%s: %w on interface %q (%q and %q)",
					label,
					errBFDListener,
					entry.Name,
					bfdSession,
					wire.Name,
				)
			}

			bfdSession = wire.Name
		}

		names[wire.Name] = true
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
		LocalASN:               0,
		RemoteASN:              0,
		PeerAddress:            netip.Addr{},
		PeerPort:               defaultBGPPeerPort,
		LocalAddress:           netip.Addr{},
		Interface:              "",
		MultihopTTL:            0,
		KeepaliveSeconds:       0,
		HoldSeconds:            0,
		ConnectRetrySeconds:    0,
		GracefulRestartSeconds: 0,
		BFD:                    wire.BFD,
		Import:                 nil,
		Export:                 nil,
		Tables:                 nil,
		RouteMetric:            0,
	}
	if err := setBGPSessionPeers(label, wire, &session); err != nil {
		return none, err
	}

	families, err := buildBGPFamilies(label, wire.Families)
	if err != nil {
		return none, err
	}

	session.Families = families
	if err := setBGPSessionTimers(label, wire, &session); err != nil {
		return none, err
	}

	if wire.RouteMetric == nil {
		return none, fmt.Errorf("%s: %w", label, errBGPRouteMetricRequired)
	}

	if *wire.RouteMetric == 0 || *wire.RouteMetric == bgpsession.KernelDefaultIPv6Metric {
		return none, fmt.Errorf(
			"%s: route-metric %d %w %d",
			label,
			*wire.RouteMetric,
			errBGPRouteMetricCollide,
			bgpsession.KernelDefaultIPv6Metric,
		)
	}

	session.RouteMetric = *wire.RouteMetric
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
	if wire.PeerAddress == "" {
		slog.Warn("networkjson: bgp-session missing peer-address", "session", label)

		return fmt.Errorf("%s: %w", label, errBGPPeerAddrRequired)
	}

	peer, err := parseAddress(label, "peer-address", wire.PeerAddress)
	if err != nil {
		return err
	}

	session.PeerAddress = peer
	if wire.PeerPort != nil {
		session.PeerPort = *wire.PeerPort
	}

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

	numbers := []struct {
		leaf   string
		value  *uint32
		target *uint32
	}{
		{leaf: "local-as", value: wire.LocalAS, target: &session.LocalASN},
		{leaf: "remote-as", value: wire.RemoteAS, target: &session.RemoteASN},
	}
	for _, number := range numbers {
		if number.value == nil {
			slog.Warn(
				"networkjson: bgp-session missing AS number",
				"session",
				label,
				"leaf",
				number.leaf,
			)

			return fmt.Errorf("%s: %s %w", label, number.leaf, errBGPRequiredNumber)
		}

		if *number.value == 0 {
			slog.Warn(
				"networkjson: bgp-session zero AS number",
				"session",
				label,
				"leaf",
				number.leaf,
			)

			return fmt.Errorf("%s: %s %w", label, number.leaf, errBGPZeroNumber)
		}

		*number.target = *number.value
	}

	if wire.MultihopTTL != nil {
		if *wire.MultihopTTL == 0 {
			slog.Warn("networkjson: bgp-session zero multihop TTL", "session", label)

			return fmt.Errorf("%s: %w", label, errBGPMultihopTTLRange)
		}

		session.MultihopTTL = *wire.MultihopTTL
	}

	return nil
}

func buildBGPFamilies(label string, raws []string) ([]bgpsession.Family, error) {
	// networkjson.Decode reads the raw JSON document, which does not include
	// defaults that libyang adds to its parsed tree. An absent or empty family
	// leaf-list needs the schema default of ipv6-unicast here.
	if len(raws) == 0 {
		return []bgpsession.Family{bgpsession.FamilyIPv6Unicast}, nil
	}

	families := make([]bgpsession.Family, 0, len(raws))
	for _, raw := range raws {
		family, known := bgpsession.ParseFamily(raw)
		if !known {
			slog.Warn(
				"networkjson: bgp-session unsupported family",
				"session",
				label,
				"family",
				raw,
			)

			return nil, fmt.Errorf(
				"%s: %w: %q (must be %s)",
				label,
				errBGPFamilyUnsupported,
				raw,
				bgpsession.FamilyIPv6Unicast,
			)
		}

		families = append(families, family)
	}

	return families, nil
}

func setBGPSessionTimers(label string, wire bgpSessionWire, session *bgpsession.Config) error {
	if wire.Hold == nil {
		slog.Warn("networkjson: bgp-session missing hold timer", "session", label)

		return fmt.Errorf("%s: %w", label, errBGPHoldRequired)
	}

	if wire.Keepalive == nil {
		slog.Warn("networkjson: bgp-session missing keepalive timer", "session", label)

		return fmt.Errorf("%s: %w", label, errBGPKeepaliveRequired)
	}

	hold := *wire.Hold
	if hold != 0 && hold < bgpsession.MinHoldSeconds {
		slog.Warn(
			"networkjson: bgp-session hold timer out of range",
			"session",
			label,
			"hold",
			hold,
		)

		return fmt.Errorf(
			"%s: hold %d %w %d and 65535",
			label,
			hold,
			errBGPHoldRange,
			bgpsession.MinHoldSeconds,
		)
	}

	if hold == 0 {
		slog.Warn("networkjson: bgp-session hold timer disabled", "session", label)

		return fmt.Errorf("%s: %w", label, errBGPHoldDisabled)
	}

	if *wire.Keepalive >= hold {
		slog.Warn(
			"networkjson: bgp-session keepalive >= hold",
			"session",
			label,
			"keepalive",
			*wire.Keepalive,
			"hold",
			hold,
		)

		return fmt.Errorf(
			"%s: keepalive %d %w %d",
			label,
			*wire.Keepalive,
			errBGPKeepaliveTooHigh,
			hold,
		)
	}

	session.HoldSeconds = uint32(hold)
	session.KeepaliveSeconds = uint32(*wire.Keepalive)

	return setBGPSessionOptionalTimers(label, wire, session)
}

func setBGPSessionOptionalTimers(
	label string,
	wire bgpSessionWire,
	session *bgpsession.Config,
) error {
	if wire.ConnectRetry != nil {
		if *wire.ConnectRetry < bgpsession.MinConnectRetrySeconds {
			slog.Warn(
				"networkjson: bgp-session connect-retry too low",
				"session",
				label,
				"connect_retry",
				*wire.ConnectRetry,
			)

			return fmt.Errorf(
				"%s: connect-retry %d %w %d",
				label,
				*wire.ConnectRetry,
				errBGPConnectRetryMin,
				bgpsession.MinConnectRetrySeconds,
			)
		}

		session.ConnectRetrySeconds = uint32(*wire.ConnectRetry)
	}

	if wire.GracefulRestartTime != nil {
		restart := *wire.GracefulRestartTime
		if restart == 0 || restart > bgpsession.MaxGracefulRestartSeconds {
			slog.Warn(
				"networkjson: bgp-session graceful-restart-time out of range",
				"session",
				label,
				"restart_time",
				restart,
			)

			return fmt.Errorf(
				"%s: graceful-restart-time %d %w %d",
				label,
				restart,
				errBGPGracefulRestartRng,
				bgpsession.MaxGracefulRestartSeconds,
			)
		}

		session.GracefulRestartSeconds = uint32(restart)
	}

	return nil
}
