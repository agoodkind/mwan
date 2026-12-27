package gateway

// System operations run bounded SSH commands on the BlueField-2 gateway for
// atomic mwan-daemon binary upgrades, rollbacks, full card reboots, kernel
// boot_id inspection, and systemd ordering-cycle checks.
//
// Example:
//
//	SwapDaemonBinary copies /usr/local/bin/mwan-daemon to .bak and .next and
//	atomically renames .next onto /usr/local/bin/mwan-daemon before restart.

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"
)

const (
	daemonBinaryPath       = "/usr/local/bin/mwan-daemon"
	daemonBinaryBackupPath = "/usr/local/bin/mwan-daemon.bak"
	daemonBinaryNextPath   = "/usr/local/bin/mwan-daemon.next"
	bootIDPath             = "/proc/sys/kernel/random/boot_id"
	orderingCycleMarker    = "Ordering cycle found"
	daemonUnitService      = "mwan-daemon.service"
)

var (
	errEmptyBootID          = errors.New("gateway returned empty kernel boot_id")
	errSystemdOrderingCycle = errors.New("systemd ordering cycle detected on gateway")
)

// SwapDaemonBinary backs up /usr/local/bin/mwan-daemon
// to .bak, stages a copy at .next, and atomically
// renames .next onto /usr/local/bin/mwan-daemon.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newLiveBinaryUpgradeAction (ovs/binary_upgrade.go)
//
// What it does:
//  1. Opens one SSH session to the gateway.
//  2. Copies the active binary to .bak and .next
//     while preserving file mode and ownership.
//  3. Atomically moves .next onto the active path.
//
// Example:
//
//	Leaves /usr/local/bin/mwan-daemon.bak ready for
//	RollbackDaemonBinary and replaces the binary.
func (c *Client) SwapDaemonBinary(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	if _, err := shell.run(
		nil,
		"sudo",
		"cp",
		"-p",
		daemonBinaryPath,
		daemonBinaryBackupPath,
	); err != nil {
		return err
	}

	if _, err := shell.run(
		nil,
		"sudo",
		"cp",
		"-p",
		daemonBinaryPath,
		daemonBinaryNextPath,
	); err != nil {
		return err
	}

	_, err = shell.run(nil, "sudo", "mv", "-f", daemonBinaryNextPath, daemonBinaryPath)

	return err
}

// RollbackDaemonBinary atomically moves
// /usr/local/bin/mwan-daemon.bak back onto
// /usr/local/bin/mwan-daemon and removes any
// leftover .next file.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newLiveBinaryUpgradeAction (ovs/binary_upgrade.go)
//
// What it does:
//  1. Atomically moves .bak onto the active path.
//  2. Removes any leftover .next staging file.
//
// Example:
//
//	Restores the pre-upgrade binary and removes
//	temporary upgrade files on the gateway.
func (c *Client) RollbackDaemonBinary(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	if _, err := shell.run(
		nil,
		"sudo",
		"mv",
		"-f",
		daemonBinaryBackupPath,
		daemonBinaryPath,
	); err != nil {
		return err
	}

	_, err = shell.run(nil, "sudo", "rm", "-f", daemonBinaryNextPath)

	return err
}

// CleanupDaemonBinary restores
// /usr/local/bin/mwan-daemon.bak if present and
// removes temporary .next and .bak files so the
// card stays clean after any failure.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newLiveBinaryUpgradeAction (ovs/binary_upgrade.go)
//
// What it does:
//  1. Checks whether .bak exists and moves it
//     back onto /usr/local/bin/mwan-daemon.
//  2. Removes .next and .bak files.
//
// Example:
//
//	Deferred cleanup restores the original binary
//	if a swap or restart fails mid-test.
func (c *Client) CleanupDaemonBinary(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	hasBackup, err := shell.test("sudo", "test", "-e", daemonBinaryBackupPath)
	if err != nil {
		return err
	}

	if hasBackup {
		if _, err := shell.run(
			nil,
			"sudo",
			"mv",
			"-f",
			daemonBinaryBackupPath,
			daemonBinaryPath,
		); err != nil {
			return err
		}
	}

	_, err = shell.run(nil, "sudo", "rm", "-f", daemonBinaryNextPath, daemonBinaryBackupPath)

	return err
}

// RebootCard initiates a reboot of the
// BlueField-2 Arm Linux card over SSH without
// touching the host server.
//
// Exception: fieldtest uses SSH here because
// gRPC cannot reboot the card operating system.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newCardRebootAction (ovs/reboot_card.go)
//
// What it does:
//  1. Runs sudo systemctl reboot --no-block on
//     the BlueField-2 gateway over SSH.
//  2. Treats an immediate SSH disconnect without
//     exit status as reboot initiated.
//
// Example:
//
//	Returns nil once systemd accepts the reboot
//	request on the BlueField-2 card.
func (c *Client) RebootCard(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	_, err = shell.run(nil, "sudo", "systemctl", "reboot", "--no-block")
	if err == nil {
		return nil
	}

	if _, missing := errors.AsType[*ssh.ExitMissingError](err); missing {
		return nil
	}

	return err
}

// BootID reads /proc/sys/kernel/random/boot_id
// from the BlueField-2 gateway over SSH.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newCardRebootAction (ovs/reboot_card.go)
//
// What it does:
//  1. Reads /proc/sys/kernel/random/boot_id over
//     SSH and trims surrounding whitespace.
//  2. Rejects an empty boot ID with an error.
//
// Example:
//
//	Returns a UUID string that changes after every
//	full BlueField-2 kernel reboot.
func (c *Client) BootID(ctx context.Context) (string, error) {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return "", err
	}
	defer closeShell()

	output, err := shell.run(nil, "cat", bootIDPath)
	if err != nil {
		return "", err
	}

	bootID := strings.TrimSpace(string(output))
	if bootID == "" {
		c.logger.Error("gateway returned empty boot_id", "err", errEmptyBootID)

		return "", errEmptyBootID
	}

	return bootID, nil
}

// CheckSystemdOrderingCycles inspects the current
// boot journal and systemd-analyze verify output
// on the gateway for any systemd ordering cycles.
//
// Callstack: cli > runner > tests > [gateway]
//
// Called by:
//
//	newCardRebootAction (ovs/reboot_card.go)
//
// What it does:
//  1. Reads systemd boot journal entries with
//     journalctl -b --no-pager -t systemd.
//  2. Runs systemd-analyze verify on
//     mwan-daemon.service.
//  3. Returns an error if either output contains
//     "Ordering cycle found".
//
// Example:
//
//	Returns nil on a clean BlueField-2 boot with
//	zero systemd ordering cycles.
func (c *Client) CheckSystemdOrderingCycles(ctx context.Context) error {
	shell, closeShell, err := c.openShell(ctx)
	if err != nil {
		return err
	}
	defer closeShell()

	journalOut, err := shell.run(nil, "sudo", "journalctl", "-b", "--no-pager", "-t", "systemd")
	if err != nil {
		return err
	}

	if cycles := findOrderingCycleLines(string(journalOut)); len(cycles) > 0 {
		detail := strings.Join(cycles, "; ")
		c.logger.Error(
			"systemd journal reported ordering cycle",
			"cycles",
			detail,
			"err",
			errSystemdOrderingCycle,
		)

		return fmt.Errorf("%w (journalctl): %s", errSystemdOrderingCycle, detail)
	}

	verifyOut, err := shell.runCombined("sudo", "systemd-analyze", "verify", daemonUnitService)
	if err != nil {
		return err
	}

	if cycles := findOrderingCycleLines(string(verifyOut)); len(cycles) > 0 {
		detail := strings.Join(cycles, "; ")
		c.logger.Error(
			"systemd-analyze verify reported ordering cycle",
			"cycles",
			detail,
			"err",
			errSystemdOrderingCycle,
		)

		return fmt.Errorf("%w (systemd-analyze): %s", errSystemdOrderingCycle, detail)
	}

	return nil
}

func (s *remoteShell) runCombined(args ...string) ([]byte, error) {
	session, err := s.client.NewSession()
	if err != nil {
		s.logger.Error("open ssh session failed", "err", err)

		return nil, fmt.Errorf("open ssh session: %w", err)
	}

	defer func() {
		_ = session.Close()
	}()

	var combined bytes.Buffer
	session.Stdout = &combined
	session.Stderr = &combined

	command := strings.Join(args, " ")
	if err := session.Run(command); err != nil {
		if _, exited := errors.AsType[*ssh.ExitError](err); exited {
			return combined.Bytes(), nil
		}

		s.logger.Error("ssh combined command failed", "addr", s.addr, "err", err)

		return nil, fmt.Errorf("ssh %s: %w", s.addr, err)
	}

	return combined.Bytes(), nil
}

func findOrderingCycleLines(output string) []string {
	var matches []string

	for line := range strings.SplitSeq(output, "\n") {
		if strings.Contains(line, orderingCycleMarker) {
			matches = append(matches, strings.TrimSpace(line))
		}
	}

	return matches
}
