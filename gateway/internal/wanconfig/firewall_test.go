package wanconfig

// Host baseline firewall tests verify management interface validation and item
// projection when a gateway stores its host firewall settings in HostBaseline.
//
// Example: HostBaseline on enmgmt0 with TCP port 22 from 192.0.2.0/24 emits the
// steering-group management-interface and management-service items.

import (
	"errors"
	"net/netip"
	"slices"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/firewall"
)

const (
	baselineManagementInterface = "enmgmt0"
	invalidBaselineKeyInterface = "enmgmt0/bad"
	baselineAllowedSource       = "192.0.2.0/24"
	baselineServiceProtocol     = "tcp"
	baselineServicePort         = uint16(22)
	firewallGroupPath           = steeringGroupPath + "/firewall"
)

func TestConfigItems_HostBaselineFirewall(t *testing.T) {
	t.Parallel()

	gateway := testGateway(testMember("att", "enatt0"))
	gateway.Connections = append(gateway.Connections, testConnection(baselineManagementInterface))
	gateway.Firewall = firewall.Config{
		Enabled: true,
		HostBaseline: &firewall.BaselineConfig{
			ManagementInterface: baselineManagementInterface,
			ManagementServices: []firewall.Service{
				{
					Protocol: baselineServiceProtocol,
					Port:     baselineServicePort,
					Sources:  []netip.Prefix{netip.MustParsePrefix(baselineAllowedSource)},
				},
			},
		},
	}

	items, err := ConfigItems(gateway)
	if err != nil {
		t.Fatalf("ConfigItems rejected valid HostBaseline: %v", err)
	}

	var got []Item

	for _, item := range items {
		if strings.HasPrefix(item.Path, firewallGroupPath+"/") {
			got = append(got, item)
		}
	}

	const servicePath = firewallGroupPath + "/management-service[protocol='tcp'][port='22']"
	want := []Item{
		{Path: firewallGroupPath + "/management-interface", Value: baselineManagementInterface},
		{Path: servicePath, Value: ""},
		{Path: servicePath + "/allowed-source", Value: baselineAllowedSource},
	}
	if !slices.Equal(got, want) {
		t.Fatalf("firewall items differ\n got: %v\nwant: %v", got, want)
	}

	rejected := gateway
	rejected.Firewall.HostBaseline = &firewall.BaselineConfig{
		ManagementInterface: invalidBaselineKeyInterface,
		ManagementServices: []firewall.Service{
			{Protocol: baselineServiceProtocol, Port: baselineServicePort},
		},
	}
	if _, err := ConfigItems(rejected); !errors.Is(err, ErrInvalidGateway) {
		t.Fatalf(
			"ConfigItems invalid baseline management key error = %v, want ErrInvalidGateway",
			err,
		)
	}
}
