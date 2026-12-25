package bgp

import (
	"slices"
	"testing"

	bgppkt "github.com/osrg/gobgp/v4/pkg/packet/bgp"
)

func TestExtractCommunitiesSortsAndDeduplicates(t *testing.T) {
	t.Parallel()

	attrs := []bgppkt.PathAttributeInterface{
		bgppkt.NewPathAttributeCommunities([]uint32{
			65000<<16 | 2,
			65000<<16 | 1,
			65000<<16 | 2,
		}),
		bgppkt.NewPathAttributeLargeCommunities([]*bgppkt.LargeCommunity{
			bgppkt.NewLargeCommunity(65000, 2, 1),
			bgppkt.NewLargeCommunity(65000, 1, 2),
			bgppkt.NewLargeCommunity(65000, 1, 2),
		}),
	}

	standard, large := ExtractCommunities(attrs)

	wantStandard := []Community{
		{ASN: 65000, Value: 1},
		{ASN: 65000, Value: 2},
	}
	if !slices.Equal(standard, wantStandard) {
		t.Fatalf("standard = %+v, want %+v", standard, wantStandard)
	}

	wantLarge := []LargeCommunity{
		{GlobalAdmin: 65000, LocalData1: 1, LocalData2: 2},
		{GlobalAdmin: 65000, LocalData1: 2, LocalData2: 1},
	}
	if !slices.Equal(large, wantLarge) {
		t.Fatalf("large = %+v, want %+v", large, wantLarge)
	}

	if got := standard[0].String(); got != "65000:1" {
		t.Fatalf("standard[0].String() = %q, want 65000:1", got)
	}

	if got := large[0].String(); got != "65000:1:2" {
		t.Fatalf("large[0].String() = %q, want 65000:1:2", got)
	}
}
