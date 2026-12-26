//go:build firewall || protocol || systemd || netns

// Package testenv provides a shared kernel IPv6 NPTv6 full-path readiness
// helper. Before sending translated IPv6 traffic across a gateway namespace,
// tests verify that ip6 mwan_npt, inet mwan_mangle, inet mwan_steer,
// inet mwan_filter forward, the WAN policy routing table default route, and
// the IPv6 policy routing rules are all present in the kernel.
//
// Example:
//
//	testenv.WaitNPTv6FullPathReady(t, daemon, testenv.NPTv6PathSpec{
//		WANInterface: "enwan0",
//		LANInterface: "enmwanbr0",
//		NPTMatch:     "2001:db8:30::1",
//		TableID:      100,
//		FWMark:       1,
//		FWMarkPrio:   100,
//		SourcePrefix: "2001:db8:30::/60",
//		FromPrio:     55,
//	}, 10*time.Second)
package testenv

import (
	"fmt"
	"os/exec"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/vishvananda/netlink"
	"golang.org/x/sys/unix"
)

const (
	nptv6ReadinessPollInterval = 50 * time.Millisecond
	nptv6DiagnosticLogLines    = 80
)

// NPTv6PathSpec describes the kernel nftables, routing table, and ip -6 rule
// entries required for bidirectional IPv6 NPTv6 forwarding on one WAN.
type NPTv6PathSpec struct {
	WANInterface string
	LANInterface string
	NPTMatch     string
	TableID      int
	FWMark       uint32
	FWMarkPrio   int
	SourcePrefix string
	FromPrio     int
	Gateway      string
}

// WaitNPTv6FullPathReady polls the current gateway network namespace until
// every kernel component of the IPv6 NPTv6 forwarding path is installed.
func WaitNPTv6FullPathReady(
	t *testing.T,
	daemon *RuntimeDaemon,
	spec NPTv6PathSpec,
	timeout time.Duration,
) {
	t.Helper()

	deadline := time.Now().Add(timeout)
	var lastMissing string

	for time.Now().Before(deadline) {
		missing := checkNPTv6FullPath(spec)
		if missing == "" {
			return
		}

		lastMissing = missing
		if daemon != nil {
			AssertRuntimeDaemonRunning(t, daemon)
		}

		time.Sleep(nptv6ReadinessPollInterval)
	}

	ruleset, _ := exec.Command("nft", "list", "ruleset").CombinedOutput()
	routes, _ := exec.Command(
		"ip",
		"-6",
		"route",
		"show",
		"table",
		strconv.Itoa(spec.TableID),
	).CombinedOutput()
	rules, _ := exec.Command("ip", "-6", "rule", "show").CombinedOutput()

	daemonLog := ""
	if daemon != nil {
		daemonLog = RuntimeLogTail(t, daemon, nptv6DiagnosticLogLines)
	}

	t.Fatalf(
		"NPTv6 full path not ready (%s): table %d routes=%s ip6_rules=%s ruleset=%s daemon=%s",
		lastMissing,
		spec.TableID,
		routes,
		rules,
		ruleset,
		daemonLog,
	)
}

func checkNPTv6FullPath(spec NPTv6PathSpec) string {
	markHex := fmt.Sprintf("0x%08x", spec.FWMark)

	if reason := checkNPTv6NFT(spec, markHex); reason != "" {
		return reason
	}

	if reason := checkNPTv6Route(spec); reason != "" {
		return reason
	}

	return checkNPTv6PolicyRules(spec)
}

func checkNPTv6NFT(spec NPTv6PathSpec, markHex string) string {
	nptOut, err := exec.Command("nft", "list", "table", "ip6", RuntimeNPTTable).CombinedOutput()
	if err != nil || !strings.Contains(string(nptOut), spec.NPTMatch) {
		return fmt.Sprintf("ip6 %s missing %q", RuntimeNPTTable, spec.NPTMatch)
	}

	manglePre, err := exec.Command(
		"nft",
		"list",
		"chain",
		"inet",
		"mwan_mangle",
		"prerouting",
	).CombinedOutput()
	markRule := fmt.Sprintf(
		`iifname "%s" ct state new meta mark set %s`,
		spec.WANInterface,
		markHex,
	)
	if err != nil ||
		!MappedRuntimeHasLine(string(manglePre), []string{markRule}) ||
		!MappedRuntimeHasLine(
			string(manglePre),
			[]string{"ct state established,related meta mark set ct mark"},
		) {
		return "inet mwan_mangle prerouting missing WAN mark or ct-restore rule"
	}

	manglePost, err := exec.Command(
		"nft",
		"list",
		"chain",
		"inet",
		"mwan_mangle",
		"postrouting",
	).CombinedOutput()
	if err != nil || !MappedRuntimeHasLine(string(manglePost), []string{"ct mark set meta mark"}) {
		return "inet mwan_mangle postrouting missing ct mark save rule"
	}

	steerFwd, err := exec.Command(
		"nft",
		"list",
		"chain",
		"inet",
		"mwan_steer",
		"forward",
	).CombinedOutput()
	steerParts := []string{
		fmt.Sprintf(`iifname "%s"`, spec.LANInterface),
		fmt.Sprintf(`oifname "%s"`, spec.WANInterface),
		"meta nfproto ipv6",
		"meta mark != " + markHex,
		"drop",
	}
	if err != nil || !MappedRuntimeHasLine(string(steerFwd), steerParts) {
		return "inet mwan_steer forward missing IPv6 steering guard"
	}

	filterFwd, err := exec.Command(
		"nft",
		"list",
		"chain",
		"inet",
		"mwan_filter",
		"forward",
	).CombinedOutput()
	filterRule := fmt.Sprintf(
		`iifname "%s" oifname "%s" meta nfproto ipv6 accept`,
		spec.WANInterface,
		spec.LANInterface,
	)
	if err != nil || !MappedRuntimeHasLine(string(filterFwd), []string{filterRule}) {
		return "inet mwan_filter forward missing WAN-to-LAN IPv6 accept rule"
	}

	return ""
}

func checkNPTv6Route(spec NPTv6PathSpec) string {
	output, err := exec.Command(
		"ip",
		"-6",
		"route",
		"show",
		"table",
		strconv.Itoa(spec.TableID),
	).CombinedOutput()
	if err != nil {
		return fmt.Sprintf("ip -6 route show table %d failed: %v", spec.TableID, err)
	}

	parts := []string{"default ", "dev " + spec.WANInterface}
	if spec.Gateway != "" {
		parts = append(parts, "via "+spec.Gateway)
	}

	if !MappedRuntimeHasLine(string(output), parts) {
		return fmt.Sprintf("table %d missing IPv6 default route on %s", spec.TableID, spec.WANInterface)
	}

	return ""
}

func checkNPTv6PolicyRules(spec NPTv6PathSpec) string {
	rules, err := netlink.RuleList(unix.AF_INET6)
	if err != nil {
		return fmt.Sprintf("list IPv6 policy rules: %v", err)
	}

	hasFWMark := false
	hasSource := spec.SourcePrefix == ""

	for _, rule := range rules {
		if rule.Table != spec.TableID {
			continue
		}

		if rule.Mark == spec.FWMark && (spec.FWMarkPrio == 0 || rule.Priority == spec.FWMarkPrio) {
			hasFWMark = true
		}

		if spec.SourcePrefix != "" &&
			rule.Src != nil &&
			rule.Src.String() == spec.SourcePrefix &&
			(spec.FromPrio == 0 || rule.Priority == spec.FromPrio) {
			hasSource = true
		}
	}

	if !hasFWMark {
		return fmt.Sprintf("ip -6 rule missing fwmark %d table %d", spec.FWMark, spec.TableID)
	}

	if !hasSource {
		return fmt.Sprintf(
			"ip -6 rule missing from %s table %d",
			spec.SourcePrefix,
			spec.TableID,
		)
	}

	return ""
}
