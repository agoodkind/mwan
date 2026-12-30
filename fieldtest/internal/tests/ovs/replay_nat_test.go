package ovs

// Unit tests for persistent UDP replay verify that
// comparing per-port mappings catches swapped
// public IPv4 addresses even when the total pool
// size stays unchanged, and catches duplicate
// zone-4 conntrack entries for one client port.
//
// Example:
//
//	Swapping 203.0.113.10 and 203.0.113.13 between
//	client ports 28000 and 28001 fails
//	TestComparePersistentMappings with
//	errPersistentMapping.

import (
	"errors"
	"net/netip"
	"testing"
)

func TestComparePersistentMappings(t *testing.T) {
	t.Parallel()

	before := make(replayMappings)
	after := make(replayMappings)

	for i := range uint16(replayCount) {
		addr := netip.MustParseAddr(natFlagsMinIP)
		if i%2 != 0 {
			addr = netip.MustParseAddr(natFlagsMaxIP)
		}

		before[replayBase+i] = addr
		after[replayBase+i] = addr
	}

	if err := comparePersistentMappings(before, after); err != nil {
		t.Fatal(err)
	}

	after[replayBase], after[replayBase+1] = after[replayBase+1], after[replayBase]
	if err := comparePersistentMappings(before, after); !errors.Is(err, errPersistentMapping) {
		t.Fatalf("swapped addresses: got %v, want persistence failure", err)
	}
}

func TestParseReplayMappings(t *testing.T) {
	t.Parallel()

	const entry = "udp,orig=(src=10.0.0.2,dst=198.51.100.2,sport=28000,dport=48611)," +
		"reply=(src=198.51.100.2,dst=203.0.113.10,sport=48611,dport=43043),zone=4"

	mappings, err := parseReplayMappings(entry+"0\n"+entry, replayBase)
	if err != nil || len(mappings) != 1 ||
		mappings[replayBase] != netip.MustParseAddr(natFlagsMinIP) {
		t.Fatalf("expected one zone 4 mapping, got %v, %v", mappings, err)
	}

	if _, err := parseReplayMappings(entry+"\n"+entry, replayBase); !errors.Is(
		err,
		errPersistentMapping,
	) {
		t.Fatalf("duplicate mapping: got %v, want failure", err)
	}
}
