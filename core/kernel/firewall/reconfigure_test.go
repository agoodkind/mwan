package firewall

// Reconfiguration tests verify how the firewall module validates replacement
// policies during runtime reload, including OVS host baseline policies.
//
// Example: Reconfigure accepts a host baseline that permits TCP port 2222 on
// enmgmt0 without internal interfaces, and rejects a baseline without services.

import (
	"context"
	"errors"
	"io"
	"log/slog"
	"strings"
	"testing"

	"goodkind.io/mwan/core/controller"
	"goodkind.io/mwan/core/firewall"
)

const (
	reconfigureManagementInterface = "enmgmt0"
	reconfigureProtocolTCP         = "tcp"
	initialManagementPort          = uint16(22)
	reloadedManagementPort         = uint16(2222)
)

type stubApplier struct{}

func (stubApplier) Apply(context.Context, firewall.Ruleset) error   { return nil }
func (stubApplier) Inspect(context.Context, firewall.Ruleset) error { return nil }

func TestReconfigureValidatesHostBaselineRuleset(t *testing.T) {
	t.Parallel()

	initial := firewall.Config{
		Enabled: true,
		HostBaseline: &firewall.BaselineConfig{
			ManagementInterface: reconfigureManagementInterface,
			ManagementServices: []firewall.Service{
				{Protocol: reconfigureProtocolTCP, Port: initialManagementPort},
			},
		},
	}

	module, err := New(initial, stubApplier{})
	if err != nil {
		t.Fatalf("New: %v", err)
	}

	module.Log = slog.New(slog.NewTextHandler(io.Discard, nil))

	reloaded := firewall.Config{
		Enabled: true,
		HostBaseline: &firewall.BaselineConfig{
			ManagementInterface: reconfigureManagementInterface,
			ManagementServices: []firewall.Service{
				{Protocol: reconfigureProtocolTCP, Port: reloadedManagementPort},
			},
		},
	}
	if err := module.Reconfigure(t.Context(), reloaded); err != nil {
		t.Fatalf("Reconfigure rejected valid HostBaseline: %v", err)
	}

	if module.cfg.HostBaseline == nil ||
		len(module.cfg.HostBaseline.ManagementServices) != 1 ||
		module.cfg.HostBaseline.ManagementServices[0].Port != reloadedManagementPort {
		t.Fatalf("stored baseline after Reconfigure = %+v", module.cfg.HostBaseline)
	}

	invalid := firewall.Config{
		Enabled: true,
		HostBaseline: &firewall.BaselineConfig{
			ManagementInterface: reconfigureManagementInterface,
		},
	}
	if err := module.Reconfigure(t.Context(), invalid); err == nil ||
		!strings.Contains(err.Error(), "at least one management service is required") {
		t.Fatalf("Reconfigure invalid baseline error = %v, want missing service error", err)
	}

	if module.cfg.HostBaseline.ManagementServices[0].Port != reloadedManagementPort {
		t.Fatalf(
			"failed Reconfigure overwrote stored port with %d",
			module.cfg.HostBaseline.ManagementServices[0].Port,
		)
	}

	disabled := reloaded
	disabled.Enabled = false
	if err := module.Reconfigure(t.Context(), disabled); !errors.Is(
		err,
		controller.ErrModuleDisabled,
	) {
		t.Fatalf("Reconfigure disabled error = %v, want ErrModuleDisabled", err)
	}
}
