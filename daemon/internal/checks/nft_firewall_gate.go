//go:build linux

package checks

// Firewall checks compile and inspect nftables policy for check-firewall and
// inspect-firewall, returning structured readback reports.
//
// Example:
//
//	Running mwan-daemon check-firewall network.json schema applies the policy in
//	an isolated network namespace and returns a FirewallInspectReport with the
//	readback lines.

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"runtime"
	"strings"
	"time"

	"golang.org/x/sys/unix"

	"goodkind.io/mwan/core/firewall"
	"goodkind.io/mwan/daemon/internal/backends/nftables"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	firewallCheckTimeout = 30 * time.Second
	threadNetNSPath      = "/proc/thread-self/ns/net"
)

var errFirewallNamespaceNotIsolated = errors.New(
	"firewall check did not enter a separate network namespace",
)

// FirewallInspectReport holds the structured result of check-firewall and
// inspect-firewall.
type FirewallInspectReport struct {
	OK    bool     `json:"ok"`
	Lines []string `json:"lines"`
	Error string   `json:"error,omitempty"`
}

// WriteText writes the firewall readback lines or the error message to w.
//
// Example:
//
//	Writing a successful FirewallInspectReport emits each readback line ending
//	with a newline.
func (report FirewallInspectReport) WriteText(output io.Writer) error {
	if report.Error != "" {
		if _, err := fmt.Fprintln(output, report.Error); err != nil {
			slog.Warn("firewall check: write error line failed", "err", err)

			return fmt.Errorf("write firewall error: %w", err)
		}

		return nil
	}

	for _, line := range report.Lines {
		if _, err := fmt.Fprintln(output, line); err != nil {
			slog.Warn("firewall check: write readback line failed", "err", err)

			return fmt.Errorf("write firewall readback: %w", err)
		}
	}

	return nil
}

func firewallErrorReport(message string) (FirewallInspectReport, int) {
	return FirewallInspectReport{
		OK:    false,
		Lines: []string{},
		Error: message,
	}, exitCheckFailed
}

func splitReadbackLines(readback string) []string {
	trimmed := strings.TrimSuffix(readback, "\n")
	if trimmed == "" {
		return []string{}
	}

	return strings.Split(trimmed, "\n")
}

// Compare the isolated process's network namespace with the caller's before
// applying firewall rules.
func checkFirewall(path, schemaDir string, isolated bool) (FirewallInspectReport, int) {
	loaded, err := networkload.Load(path, schemaDir)
	if err != nil {
		return firewallErrorReport(err.Error())
	}

	desired, err := loaded.Firewall.Ruleset()
	if err != nil {
		return firewallErrorReport(err.Error())
	}

	if !loaded.Firewall.Enabled {
		return firewallErrorReport("firewall ownership is disabled")
	}

	ctx, cancel := context.WithTimeout(context.Background(), firewallCheckTimeout)
	defer cancel()
	if isolated {
		if err := verifyDifferentNamespace(); err != nil {
			return firewallErrorReport(err.Error())
		}

		return applyAndInspectFirewall(ctx, desired)
	}

	return runFirewallCheckIsolated(ctx, desired)
}

func applyAndInspectFirewall(
	ctx context.Context,
	desired firewall.Ruleset,
) (FirewallInspectReport, int) {
	if err := nftables.Apply(ctx, desired); err != nil {
		return firewallErrorReport(err.Error())
	}

	readback, err := nftables.Inspect(ctx, desired)
	if err != nil {
		return firewallErrorReport(err.Error())
	}

	return FirewallInspectReport{
		OK:    true,
		Lines: splitReadbackLines(readback),
		Error: "",
	}, exitCheckOK
}

func inspectFirewall(path, schemaDir string) (FirewallInspectReport, int) {
	loaded, err := networkload.Load(path, schemaDir)
	if err != nil {
		return firewallErrorReport(err.Error())
	}

	if !loaded.Firewall.Enabled {
		return firewallErrorReport("firewall ownership is disabled")
	}

	desired, err := loaded.Firewall.Ruleset()
	if err != nil {
		return firewallErrorReport(err.Error())
	}

	ctx, cancel := context.WithTimeout(context.Background(), firewallCheckTimeout)
	defer cancel()
	readback, err := nftables.Inspect(ctx, desired)
	if err != nil {
		return firewallErrorReport(err.Error())
	}

	return FirewallInspectReport{
		OK:    true,
		Lines: splitReadbackLines(readback),
		Error: "",
	}, exitCheckOK
}

// runFirewallCheckIsolated unshares the network namespace on a locked OS
// thread, runs firewall.Apply and firewall.Inspect in that namespace, and
// restores the caller's namespace via setns before unlocking. If setns fails,
// the thread stays locked so the Go runtime terminates the tainted OS thread.
func runFirewallCheckIsolated(
	ctx context.Context,
	desired firewall.Ruleset,
) (FirewallInspectReport, int) {
	slog.InfoContext(ctx, "start isolated firewall check")
	runtime.LockOSThread()
	restored := false
	defer func() {
		if restored {
			runtime.UnlockOSThread()
		}
	}()

	parentNamespace, err := os.Open(threadNetNSPath)
	if err != nil {
		restored = true

		return firewallErrorReport(err.Error())
	}
	defer parentNamespace.Close()

	parentID, err := os.Readlink(threadNetNSPath)
	if err != nil {
		restored = true
		slog.ErrorContext(ctx, "read caller network namespace failed", "err", err)

		return firewallErrorReport(fmt.Sprintf("cannot verify caller network namespace: %v", err))
	}

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		restored = true
		slog.ErrorContext(ctx, "unshare network namespace failed", "err", err)

		return firewallErrorReport(fmt.Sprintf("unshare network namespace: %v", err))
	}

	defer func() {
		if setnsErr := unix.Setns(int(parentNamespace.Fd()), unix.CLONE_NEWNET); setnsErr != nil {
			slog.ErrorContext(ctx, "restore caller network namespace failed", "err", setnsErr)

			return
		}

		restored = true
	}()

	currentID, err := os.Readlink(threadNetNSPath)
	if err != nil {
		slog.ErrorContext(ctx, "read isolated network namespace failed", "err", err)

		return firewallErrorReport(fmt.Sprintf("cannot verify isolated network namespace: %v", err))
	}

	if !strings.HasPrefix(parentID, "net:[") || !strings.HasPrefix(currentID, "net:[") ||
		parentID == currentID {
		return firewallErrorReport(errFirewallNamespaceNotIsolated.Error())
	}

	return applyAndInspectFirewall(ctx, desired)
}

func verifyDifferentNamespace() error {
	parent, err := os.Readlink("/proc/self/fd/3")
	if err != nil {
		slog.Error("read caller network namespace failed", "err", err)

		return fmt.Errorf("cannot verify caller network namespace: %w", err)
	}

	current, err := os.Readlink(threadNetNSPath)
	if err != nil {
		slog.Error("read isolated network namespace failed", "err", err)

		return fmt.Errorf("cannot verify isolated network namespace: %w", err)
	}

	if !strings.HasPrefix(parent, "net:[") || !strings.HasPrefix(current, "net:[") ||
		parent == current {
		return errFirewallNamespaceNotIsolated
	}

	return nil
}
