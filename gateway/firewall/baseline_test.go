package firewall_test

// Host baseline tests verify nftables compilation when Open vSwitch forwards
// transit packets and Linux protects only the host control plane.
//
// Example: management interface enmgmt0 permits TCP port 22 from 192.0.2.0/24
// without internal interfaces, and Compile returns only the three filter chains.

import (
	"net/netip"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/firewall"
)

const (
	testManagementInterface = "enmgmt0"
	testManagementSource    = "192.0.2.0/24"
	testInvalidInterface    = "bad iface"
	testProtocolTCP         = "tcp"
	testSSHPort             = uint16(22)
)

func TestBaselineValidateAllowsEmptyInternalInterfaces(t *testing.T) {
	t.Parallel()

	baseline := firewall.BaselineConfig{
		ManagementInterface: testManagementInterface,
		ManagementServices: []firewall.Service{
			{Protocol: testProtocolTCP, Port: testSSHPort},
		},
	}
	if err := baseline.Validate(); err != nil {
		t.Fatalf("BaselineConfig.Validate rejected empty InternalInterfaces: %v", err)
	}

	invalidListed := baseline
	invalidListed.InternalInterfaces = []string{testInvalidInterface}
	if err := invalidListed.Validate(); err == nil ||
		!strings.Contains(err.Error(), "internal interface") {
		t.Fatalf("BaselineConfig.Validate error = %v, want internal interface error", err)
	}

	kernelConfig := firewall.Config{
		Enabled:             true,
		ManagementInterface: testManagementInterface,
		ManagementServices: []firewall.Service{
			{Protocol: testProtocolTCP, Port: testSSHPort},
		},
	}
	if err := kernelConfig.Validate(); err == nil ||
		!strings.Contains(err.Error(), "at least one internal interface is required") {
		t.Fatalf("Config.Validate error = %v, want missing internal interface error", err)
	}
}

func TestCompileDispatchesHostBaseline(t *testing.T) {
	t.Parallel()

	baseline := firewall.BaselineConfig{
		ManagementInterface: testManagementInterface,
		ManagementServices: []firewall.Service{
			{
				Protocol: testProtocolTCP,
				Port:     testSSHPort,
				Sources:  []netip.Prefix{netip.MustParsePrefix(testManagementSource)},
			},
		},
	}

	want, err := firewall.CompileBaseline(baseline)
	if err != nil {
		t.Fatalf("CompileBaseline: %v", err)
	}

	got, err := firewall.Compile(firewall.Config{
		Enabled:      true,
		HostBaseline: &baseline,
	})
	if err != nil {
		t.Fatalf("Compile with HostBaseline: %v", err)
	}

	if got.String() != want.String() {
		t.Fatalf("Compile ruleset differs from CompileBaseline:\ngot:\n%s\nwant:\n%s", got, want)
	}

	if len(got.Chains) != 3 || len(got.Sets) != 0 {
		t.Fatalf("chains = %d, sets = %d, want 3 chains and 0 sets", len(got.Chains), len(got.Sets))
	}

	rendered := got.String()
	if !strings.Contains(rendered, testManagementInterface) ||
		!strings.Contains(rendered, "dport 22") {
		t.Fatalf("compiled baseline omitted management service rule:\n%s", rendered)
	}
}
