package ops

// Unit tests for bgp-gr-negotiation-cold-boot-guard
// verify BIRD graceful restart off configuration
// and cold-boot journal guard detection.
//
// Example:
//
//	validateColdBootJournal rejects log lines
//	reporting LocalRestarting on cold start.

import (
	"errors"
	"strings"
	"testing"
)

func TestBGPGROffBIRDConfDisablesGracefulRestart(t *testing.T) {
	t.Parallel()

	text := string(bgpGROffBIRDConf)
	if !strings.Contains(text, "graceful restart off;") {
		t.Fatal("bgp_gr_off_bird.conf missing graceful restart off directive")
	}

	if strings.Contains(text, "graceful restart aware") {
		t.Fatal("bgp_gr_off_bird.conf must not enable graceful restart aware")
	}
}

func TestValidateColdBootJournal(t *testing.T) {
	t.Parallel()

	if err := validateColdBootJournal("mwan-daemon started cleanly\n"); err != nil {
		t.Fatalf("validateColdBootJournal(clean) = %v, want nil", err)
	}

	bad := "mwan-daemon: " + localRestartingColdMarker + "\n"
	if err := validateColdBootJournal(bad); !errors.Is(err, errBGPGRColdBootLocalRestarting) {
		t.Fatalf("validateColdBootJournal(bad) = %v, want %v", err, errBGPGRColdBootLocalRestarting)
	}
}
