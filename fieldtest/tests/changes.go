package tests

// Restart and change tests verify that mwan-daemon control-plane restarts
// keep forwarding packets with expected translated headers and intact routes.
//
// Example:
//
//	mwan-fieldtest run changes clean-restart --config lab.json runs at
//	MTU 1500 and MTU 1600 across both IPv4 and IPv6 streams.

import (
	"bytes"
	"fmt"
	"log/slog"
	"os/exec"
	"strings"
	"time"

	"goodkind.io/mwan/fieldtest/internal/fault"
	"goodkind.io/mwan/fieldtest/internal/harness"
	"goodkind.io/mwan/fieldtest/internal/lab"
	"goodkind.io/mwan/fieldtest/internal/loadgen"
	"goodkind.io/mwan/fieldtest/internal/stream"
)

const (
	cleanRestartMTU1500   = 1500
	cleanRestartMTU1600   = 1600
	cleanRestartDropCount = 5
	restartHealthyTimeout = 2 * time.Minute
)

var cleanRestart = harness.Test{
	Group:    "changes",
	ID:       "clean-restart",
	Summary:  "Restart mwan-daemon. No packets are lost, and the route stays.",
	Requires: []lab.Capability{lab.OpenFlowDataplane},
	MTUs:     []int{cleanRestartMTU1500, cleanRestartMTU1600},
	Risk:     "",
	Catches:  []fault.Fault{fault.DropPackets(cleanRestartDropCount), fault.RemoveRoute()},
	Run: func(run *harness.T) {
		net := run.SingleISP()
		traffic := net.SendNumberedUDP(loadgen.BothFamilies, loadgen.BothDirections)

		restartMwanOverSSH(run)

		traffic.Stop()
		run.Expect(stream.NoPacketLoss(traffic))
		run.Expect(stream.ArrivedAsExpected(traffic))
		run.Expect(harness.NoRouteRemoved(net))
	},
}

// Exception: fieldtest does not use SSH. Only clean-restart does,
// because gRPC cannot restart mwan-daemon. Ask the user before you
// add another SSH call.
func restartMwanOverSSH(run *harness.T) {
	sshHost := run.Config().Gateway.ResolvedSSHHost()
	if sshHost == "" {
		run.Fail("gateway ssh host is empty")

		return
	}

	if err := run.VerifyManagementRoute(sshHost); err != nil {
		slog.Error("ssh management route check failed", "host", sshHost, "err", err)
		run.Fail(fmt.Sprintf("verify ssh management route for %s: %v", sshHost, err))

		return
	}

	run.WaitSoak()
	run.BeginRestartWindow()

	slog.Info("restarting mwan-daemon over ssh", "host", sshHost)

	var stderr bytes.Buffer
	cmd := exec.CommandContext(
		run.Context(),
		"ssh",
		sshHost,
		"sudo",
		"systemctl",
		"restart",
		"mwan-daemon",
	)
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		detail := strings.TrimSpace(stderr.String())
		slog.Error(
			"restart mwan-daemon over ssh failed",
			"host",
			sshHost,
			"stderr",
			detail,
			"err",
			err,
		)

		if detail != "" {
			run.Fail(fmt.Sprintf("restart mwan-daemon over ssh: %v (stderr: %s)", err, detail))
		} else {
			run.Fail(fmt.Sprintf("restart mwan-daemon over ssh: %v", err))
		}

		return
	}

	run.WaitGatewayHealthy(restartHealthyTimeout)
	run.WaitSoak()
}
