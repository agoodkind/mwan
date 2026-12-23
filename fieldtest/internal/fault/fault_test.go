package fault_test

import (
	"context"
	"errors"
	"testing"

	"goodkind.io/mwan/fieldtest/internal/fault"
)

func TestDropPacketsFault(t *testing.T) {
	item := fault.DropPackets(5)
	if item.Name() != "drop-packets-5" {
		t.Fatalf("Name() = %q, want drop-packets-5", item.Name())
	}

	if item.PairedCheck() != "no-packet-loss" {
		t.Fatalf("PairedCheck() = %q, want no-packet-loss", item.PairedCheck())
	}

	if _, err := item.Apply(
		context.Background(),
		fault.Target{},
	); !errors.Is(err, fault.ErrHandlerMissing) {
		t.Fatalf("missing handler: got %v, want ErrHandlerMissing", err)
	}

	var gotNS, gotIface string
	var gotCount int
	cleaned := false
	cleanup, err := item.Apply(
		context.Background(),
		fault.Target{
			ISPNamespace: "isp",
			ISPInterface: "nic1",
			InstallDrop: func(nsName string, iface string, count int) (func() error, error) {
				gotNS = nsName
				gotIface = iface
				gotCount = count

				return func() error {
					cleaned = true

					return nil
				}, nil
			},
		},
	)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if gotNS != "isp" || gotIface != "nic1" || gotCount != 5 {
		t.Fatalf("unexpected args: %q %q %d", gotNS, gotIface, gotCount)
	}

	if err := cleanup(); err != nil || !cleaned {
		t.Fatalf("cleanup failed: err=%v cleaned=%t", err, cleaned)
	}
}

func TestRemoveRouteFault(t *testing.T) {
	item := fault.RemoveRoute()
	if item.Name() != "remove-route" {
		t.Fatalf("Name() = %q, want remove-route", item.Name())
	}

	if item.PairedCheck() != "no-route-removed" {
		t.Fatalf("PairedCheck() = %q, want no-route-removed", item.PairedCheck())
	}

	if _, err := item.Apply(
		context.Background(),
		fault.Target{},
	); !errors.Is(err, fault.ErrHandlerMissing) {
		t.Fatalf("missing handler: got %v, want ErrHandlerMissing", err)
	}

	deleted := false
	added := false
	cleanup, err := item.Apply(
		context.Background(),
		fault.Target{
			RouteNamespace: "probe",
			RoutePrefix:    "0.0.0.0/0",
			RouteGateway:   "10.0.0.1",
			RouteInterface: "nic0",
			DeleteRoute: func(nsName string, prefix string, gateway string, iface string) error {
				deleted = nsName == "probe" && prefix == "0.0.0.0/0" && gateway == "10.0.0.1" &&
					iface == "nic0"

				return nil
			},
			AddRoute: func(nsName string, prefix string, gateway string, iface string) error {
				added = nsName == "probe" && prefix == "0.0.0.0/0" && gateway == "10.0.0.1" &&
					iface == "nic0"

				return nil
			},
		},
	)
	if err != nil {
		t.Fatalf("Apply: %v", err)
	}

	if !deleted {
		t.Fatal("expected DeleteRoute to be called with target route")
	}

	if err := cleanup(); err != nil || !added {
		t.Fatalf("cleanup failed: err=%v added=%t", err, added)
	}
}
