package netlink

import (
	"fmt"
	"log/slog"

	"goodkind.io/mwan/core/kernel/autoconfiguration"
	"goodkind.io/mwan/core/netstate"
)

// NewPolicyBackend returns a Linux netlink/sysctl-backed PolicyBackend.
//
// Callstack: start > runtime > [netlink] > autoconfig
//
// Called by:
//
//	daemon runtime kernel module registration.
//
// What it does:
//  1. Wires ValidateOwnedKernelPolicyJournal and
//     NewOwnedKernelPolicyReconciler into PolicyBackend.
//
// Example:
//
//	"/run/mwan/kernel-policy.json" -> OwnedKernelPolicyReconciler
func NewPolicyBackend(journalIO JournalIO) autoconfiguration.PolicyBackend {
	return autoconfiguration.PolicyBackend{
		ValidateJournal: func(stateFile string) error {
			if err := ValidateOwnedKernelPolicyJournal(stateFile, journalIO.Read); err != nil {
				slog.Warn(
					"netlink: validate kernel policy journal failed",
					"path",
					stateFile,
					"err",
					err,
				)

				return fmt.Errorf("validate kernel policy journal %s: %w", stateFile, err)
			}

			return nil
		},
		OpenReconciler: func(
			stateFile string,
			sysctl netstate.SysctlRunner,
		) (autoconfiguration.PolicyReconciler, error) {
			rec, err := NewOwnedKernelPolicyReconciler(stateFile, sysctl, journalIO)
			if err != nil {
				slog.Warn(
					"netlink: open kernel policy reconciler failed",
					"path",
					stateFile,
					"err",
					err,
				)

				return nil, fmt.Errorf("open kernel policy reconciler %s: %w", stateFile, err)
			}

			return rec, nil
		},
	}
}
