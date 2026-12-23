package addresses

import (
	"bytes"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/interfaceintent"
	"goodkind.io/mwan/daemon/internal/controller"
	"goodkind.io/mwan/daemon/internal/netif"
	"goodkind.io/mwan/daemon/internal/wanstate"
)

func TestAddressesInitRegistersOnLinkReadyAndHealthTransitionHooks(t *testing.T) {
	t.Parallel()

	const (
		connectionID = "isp-a"
		ifaceName    = "wan0"
	)

	cfg := Config{
		Connections: []interfaceintent.Connection{
			{ID: connectionID, Name: ifaceName, Owner: interfaceintent.OwnerMWAN},
		},
		StateFile: filepath.Join(t.TempDir(), "addresses.json"),
	}
	module, err := New(cfg)
	if err != nil {
		t.Fatal(err)
	}

	var logBuffer bytes.Buffer
	logger := slog.New(slog.NewTextHandler(&logBuffer, nil))
	store := wanstate.New()
	onLinkReady := &controller.LinkReadyHandler{}

	module.sessions[connectionID] = &dhcpSession{
		ready:  netif.OwnedLinkResult{Name: ifaceName},
		client: &netif.DHCPClient{},
	}
	module.dhcpv6Sessions[connectionID] = &dhcpv6Session{
		ready:  netif.OwnedLinkResult{Name: ifaceName},
		client: &netif.DHCPv6PDClient{},
	}

	env := &controller.Env{
		Log:         logger,
		LiveState:   store,
		OnLinkReady: onLinkReady,
	}
	if err := module.Init(t.Context(), env); err != nil {
		t.Fatalf("Init failed: %v", err)
	}

	// One symmetric OnLinkReady notification wakes both IPv4 and IPv6 clients.
	onLinkReady.Notify(ifaceName)
	if !strings.Contains(logBuffer.String(), "addresses: DHCPv6 link up") {
		t.Fatalf("OnLinkReady did not wake DHCPv6 session; logs:\n%s", logBuffer.String())
	}

	// Generic health transitions on wanstate.Store are filtered cleanly without
	// triggering DHCPv6 wakes or panicking on non-IPv4/non-unhealthy events.
	store.PublishHealthTransition(wanstate.HealthTransition{
		Iface:    ifaceName,
		Family:   "ipv6",
		Previous: wanstate.HealthHealthy,
		Current:  wanstate.HealthUnhealthy,
	})
	store.PublishHealthTransition(wanstate.HealthTransition{
		Iface:    ifaceName,
		Family:   "ipv4",
		Previous: wanstate.HealthHealthy,
		Current:  wanstate.HealthUnhealthy,
	})
}
