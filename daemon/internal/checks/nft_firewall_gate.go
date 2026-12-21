//go:build linux

package checks

// Firewall checks compile the same nftables policy as the daemon, including
// the host baseline on OVS gateways. Validation applies rules in a separate
// Linux network namespace. Inspection reads the caller's rules in place.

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

	"goodkind.io/mwan/daemon/firewall"
	"goodkind.io/mwan/daemon/networkload"
)

const (
	firewallCheckTimeout = 30 * time.Second
	threadNetNSPath      = "/proc/thread-self/ns/net"
)

var errFirewallNamespaceNotIsolated = errors.New(
	"firewall check did not enter a separate network namespace",
)

// Compare the isolated process's network namespace with the caller's before
// applying firewall rules.
func checkFirewall(path, schemaDir string, isolated bool, output, diagnostics io.Writer) int {
	loaded, err := networkload.Load(path, schemaDir)
	if err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	desired, err := loaded.Firewall.Ruleset()
	if err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	if !loaded.Firewall.Enabled {
		fmt.Fprintln(diagnostics, "firewall ownership is disabled")

		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), firewallCheckTimeout)
	defer cancel()
	if isolated {
		if err := verifyDifferentNamespace(); err != nil {
			fmt.Fprintln(diagnostics, err)

			return 1
		}

		return applyAndInspectFirewall(ctx, desired, output, diagnostics)
	}

	return runFirewallCheckIsolated(ctx, desired, output, diagnostics)
}

func applyAndInspectFirewall(
	ctx context.Context,
	desired firewall.Ruleset,
	output io.Writer,
	diagnostics io.Writer,
) int {
	if err := firewall.Apply(ctx, desired); err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	readback, err := firewall.Inspect(ctx, desired)
	if err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	fmt.Fprint(output, readback)

	return 0
}

func inspectFirewall(path, schemaDir string, output, diagnostics io.Writer) int {
	loaded, err := networkload.Load(path, schemaDir)
	if err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	if !loaded.Firewall.Enabled {
		fmt.Fprintln(diagnostics, "firewall ownership is disabled")

		return 1
	}

	desired, err := loaded.Firewall.Ruleset()
	if err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	ctx, cancel := context.WithTimeout(context.Background(), firewallCheckTimeout)
	defer cancel()
	readback, err := firewall.Inspect(ctx, desired)
	if err != nil {
		fmt.Fprintln(diagnostics, err)

		return 1
	}

	fmt.Fprint(output, readback)

	return 0
}

// runFirewallCheckIsolated unshares the network namespace on a locked OS
// thread, runs firewall.Apply and firewall.Inspect in that namespace, and
// restores the caller's namespace via setns before unlocking. If setns fails,
// the thread stays locked so the Go runtime terminates the tainted OS thread.
func runFirewallCheckIsolated(
	ctx context.Context,
	desired firewall.Ruleset,
	output io.Writer,
	diagnostics io.Writer,
) int {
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
		fmt.Fprintln(diagnostics, err)

		return 1
	}
	defer parentNamespace.Close()

	parentID, err := os.Readlink(threadNetNSPath)
	if err != nil {
		restored = true
		slog.ErrorContext(ctx, "read caller network namespace failed", "err", err)
		fmt.Fprintf(diagnostics, "cannot verify caller network namespace: %v\n", err)

		return 1
	}

	if err := unix.Unshare(unix.CLONE_NEWNET); err != nil {
		restored = true
		slog.ErrorContext(ctx, "unshare network namespace failed", "err", err)
		fmt.Fprintf(diagnostics, "unshare network namespace: %v\n", err)

		return 1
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
		fmt.Fprintf(diagnostics, "cannot verify isolated network namespace: %v\n", err)

		return 1
	}

	if !strings.HasPrefix(parentID, "net:[") || !strings.HasPrefix(currentID, "net:[") ||
		parentID == currentID {
		fmt.Fprintln(diagnostics, errFirewallNamespaceNotIsolated)

		return 1
	}

	return applyAndInspectFirewall(ctx, desired, output, diagnostics)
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
