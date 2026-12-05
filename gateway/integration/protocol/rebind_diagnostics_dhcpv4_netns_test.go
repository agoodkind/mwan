//go:build linux && protocol

package protocol_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"github.com/vishvananda/netns"
	"golang.org/x/sys/unix"
	"goodkind.io/mwan/gateway/integration/internal/testenv"
)

func logDHCPv4RebindFailure(
	t *testing.T,
	daemon *testenv.RuntimeDaemon,
	service testenv.ProtocolService,
	gateway netns.NsHandle,
	root string,
	initialKeaLog string,
	initialExpiry time.Time,
) {
	t.Helper()
	if !t.Failed() {
		return
	}
	t.Logf("DHCPv4 failure state observed_at=%s original_lease_expiry=%s",
		time.Now().UTC().Format(time.RFC3339Nano), initialExpiry.UTC().Format(time.RFC3339Nano))
	if err := netns.Set(gateway); err != nil {
		t.Logf("inspect gateway network namespace: %v", err)
	} else {
		logDHCPv4RebindKernelState(t)
	}
	leaseDirectory := filepath.Join(root, "leases", "wan")
	entries, err := os.ReadDir(leaseDirectory)
	t.Logf("WAN lease directory entries=%v err=%v", entries, err)
	for _, entry := range entries {
		if filepath.Ext(entry.Name()) == ".json" {
			logDHCPv4RebindFile(t, filepath.Join(leaseDirectory, entry.Name()))
		}
	}
	for _, journal := range []string{"owned-links.json", "owned-addresses.json", "kernel-policy.json"} {
		logDHCPv4RebindFile(t, filepath.Join(root, journal))
	}
	logDHCPv4RebindFile(t, "/var/lib/kea/leases4.csv")
	logDHCPv4RebindFile(t, initialKeaLog)
	logDHCPv4RebindFile(t, service.LogPath)
	logDHCPv4RebindFile(t, daemon.LogPath)
}

func logDHCPv4RebindKernelState(t *testing.T) {
	t.Helper()
	link, err := netlink.LinkByName("enatt0")
	if err != nil {
		t.Logf("enatt0 lookup: %v", err)
	} else {
		attributes := link.Attrs()
		addresses, err := netlink.AddrList(link, netlink.FAMILY_ALL)
		t.Logf("enatt0 index=%d alias=%q flags=%s addresses=%v err=%v",
			attributes.Index, attributes.Alias, attributes.Flags, addresses, err)
	}
	for _, table := range []int{unix.RT_TABLE_MAIN, 100} {
		routes, err := netlink.RouteListFiltered(
			netlink.FAMILY_V4, &netlink.Route{Table: table}, netlink.RT_FILTER_TABLE,
		)
		t.Logf("IPv4 table %d routes=%v err=%v", table, routes, err)
		for _, route := range routes {
			t.Logf("IPv4 table %d route destination=%v gateway=%v index=%d metric=%d scope=%d protocol=%d",
				table, route.Dst, route.Gw, route.LinkIndex, route.Priority, route.Scope, route.Protocol)
		}
	}
}

func logDHCPv4RebindFile(t *testing.T, path string) {
	t.Helper()
	data, err := os.ReadFile(path)
	t.Logf("%s read error=%v\n%s", path, err, data)
}
