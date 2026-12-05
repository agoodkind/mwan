//go:build linux && protocol

package protocol_test

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"goodkind.io/mwan/gateway/integration/internal/testenv"
	"goodkind.io/mwan/gateway/networkload"
)

func waitKernelPolicyStartup(
	t *testing.T,
	baseline, configured *testenv.RuntimeDaemon,
	baselineState, root, networkDir, schemaDir string,
) {
	t.Helper()
	defer func() {
		if !t.Failed() {
			return
		}
		t.Logf("baseline state after forced shutdown:\n%s", baselineState)
		t.Logf("configured startup state:\n%s", describeKernelPolicyState(root))
		t.Logf("configured startup intent: %s", describeKernelPolicyIntent(networkDir, schemaDir))
		t.Log("configured daemon owned-link apply result is unavailable: this fixture disables WANCONFIG operational publication with publish = false")
		t.Logf("baseline daemon log:\n%s", testenv.RuntimeDaemonLog(t, baseline))
		t.Logf("configured daemon log:\n%s", testenv.RuntimeDaemonLog(t, configured))
	}()
	waitKernelPolicyValue(t, configured, "ipv6", "enatt0", "ra_defrtr_metric", "777")
}

func describeKernelPolicyState(root string) string {
	var state strings.Builder
	fmt.Fprintf(&state, "observed_at=%s\n", time.Now().UTC().Format(time.RFC3339Nano))
	link, err := netlink.LinkByName("enatt0")
	if err != nil {
		fmt.Fprintf(&state, "enatt0 lookup: %v\n", err)
	} else {
		attributes := link.Attrs()
		fmt.Fprintf(
			&state,
			"enatt0 index=%d parent=%d alias=%q flags=%s operstate=%s\n",
			attributes.Index, attributes.ParentIndex, attributes.Alias, attributes.Flags, attributes.OperState,
		)
	}
	for _, leaf := range []string{
		"ipv4/conf/enatt0/arp_ignore",
		"ipv4/conf/enatt0/forwarding",
		"ipv6/conf/enatt0/forwarding",
		"ipv6/conf/enatt0/autoconf",
		"ipv6/conf/enatt0/accept_ra",
		"ipv6/conf/enatt0/accept_ra_defrtr",
		"ipv6/conf/enatt0/ra_defrtr_metric",
	} {
		data, err := os.ReadFile(filepath.Join("/proc/sys/net", leaf))
		fmt.Fprintf(&state, "%s=%q err=%v\n", leaf, strings.TrimSpace(string(data)), err)
	}
	for _, journal := range []string{"links.json", "kernel-policy.json"} {
		data, err := os.ReadFile(filepath.Join(root, journal))
		fmt.Fprintf(&state, "%s err=%v\n%s\n", journal, err, data)
	}
	return state.String()
}

func describeKernelPolicyIntent(networkDir, schemaDir string) string {
	config, err := networkload.Load(filepath.Join(networkDir, "network.json"), schemaDir)
	if err != nil {
		return err.Error()
	}
	for _, connection := range config.Connections {
		if connection.ID.String() != "att" || connection.IPv6 == nil {
			continue
		}
		ipv6 := connection.IPv6
		metric := "absent"
		if ipv6.RouteMetric != nil {
			metric = fmt.Sprint(*ipv6.RouteMetric)
		}
		return fmt.Sprintf("att owner=%s IPv6 route metric=%s gateway=%s", connection.Owner, metric, ipv6.Gateway)
	}
	return "parsed WANCONFIG lacks IPv6 intent for att"
}
