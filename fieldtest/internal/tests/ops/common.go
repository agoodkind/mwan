// Package ops defines control-plane, operations,
// and platform fieldtest scenarios for mwan.
//
// Example:
//
//	ops.CardHostFirewallEnforcement() builds the
//	card-host-firewall-enforcement scenario
//	verifying BlueField-2 nftables host rules.
package ops

import (
	"context"
	_ "embed"
	"net/netip"
	"time"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

//go:embed configs/base_network.json
var baseNetworkJSON []byte

//go:embed configs/base_config.toml
var baseConfigTOML []byte

//go:embed configs/base_bird.conf
var baseBIRDConf []byte

const (
	probeNamespace = "probe"
	ispNamespace   = "isp"
	linkProbeNIC   = "nic0"
	linkISPNIC     = "nic1"
	probeMAC       = "00:00:5e:00:53:01"

	controlPlaneMTU  = 1500
	defaultProbeWait = 2 * time.Second
	restoreWait      = 30 * time.Second
	pollInterval     = 250 * time.Millisecond

	nftFamilyInet      = "inet"
	nftTableMWANFilter = "mwan_filter"
)

type controlPlaneTestSpec struct {
	id            string
	summary       string
	networkJSON   []byte
	configTOML    []byte
	birdConf      []byte
	ports         []runner.HostPort
	action        func(ctx context.Context, host runner.Host, gw runner.Gateway) error
	actionCleanup func(ctx context.Context, host runner.Host, gw runner.Gateway) error
}

func newControlPlaneTest(spec controlPlaneTestSpec) runner.Test {
	networkJSON := spec.networkJSON
	if len(networkJSON) == 0 {
		networkJSON = baseNetworkJSON
	}

	configTOML := spec.configTOML
	if len(configTOML) == 0 {
		configTOML = baseConfigTOML
	}

	birdConf := spec.birdConf
	if len(birdConf) == 0 {
		birdConf = baseBIRDConf
	}

	ports := spec.ports
	if len(ports) == 0 {
		ports = singleISPPorts()
	}

	return runner.Test{
		ID:          spec.id,
		Summary:     spec.summary,
		SkipGateway: false,
		Gateway: runner.GatewayConfig{
			NetworkJSON: networkJSON,
			ConfigTOML:  configTOML,
		},
		Ports:        ports,
		BIRDConfig:   birdConf,
		DHCPv4Server: nil,
		DHCPv6Server: nil,
		RequiredRoutes: []netip.Prefix{
			netip.MustParsePrefix("0.0.0.0/0"),
			netip.MustParsePrefix("::/0"),
		},
		WatchNS:                  probeNamespace,
		WatchedRoute:             netip.MustParsePrefix("0.0.0.0/0"),
		ExpectRouteRemovalWithin: 0,
		MTUs:                     []int{controlPlaneMTU},
		Streams:                  nil,
		Throughput:               nil,
		Offload:                  nil,
		Action:                   spec.action,
		ActionBeforeTraffic:      false,
		ActionCleanup:            spec.actionCleanup,
		WatchAfterAction:         false,
	}
}

func singleISPPorts() []runner.HostPort {
	return []runner.HostPort{
		{
			Namespace:  probeNamespace,
			Link:       linkProbeNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        probeMAC,
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("10.0.0.2/24"),
				netip.MustParsePrefix("fd00:10::2/64"),
			},
			LoopbackAddrs: nil,
			Routes:        nil,
			Neighbors:     nil,
		},
		{
			Namespace:  ispNamespace,
			Link:       linkISPNIC,
			ParentLink: "",
			VLANID:     0,
			Tunnel:     nil,
			MAC:        "",
			Addrs: []netip.Prefix{
				netip.MustParsePrefix("203.0.113.1/24"),
				netip.MustParsePrefix("2001:db8:30::ffff/64"),
			},
			LoopbackAddrs: []netip.Prefix{
				netip.MustParsePrefix("198.51.100.2/32"),
				netip.MustParsePrefix("2001:db8:20::2/128"),
			},
			Routes: []runner.HostRoute{
				{
					Dst: netip.MustParsePrefix("2001:db8:10::/48"),
					Via: netip.MustParseAddr("2001:db8:30::1"),
				},
			},
			Neighbors: nil,
		},
	}
}
