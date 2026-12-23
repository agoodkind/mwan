package result

import (
	"strings"
	"time"
)

// CheckStatus is the outcome of one verification check.
type CheckStatus string

const (
	// StatusPass means the check satisfied its requirement.
	StatusPass CheckStatus = "pass"
	// StatusFail means the check observed a failure or invalid state.
	StatusFail CheckStatus = "fail"
	// StatusNotMeasured means required evidence was missing or empty.
	StatusNotMeasured CheckStatus = "not_measured"
)

// RunIdentity records the exact software, configuration, and lab inputs
// attached to every test result and cached step.
type RunIdentity struct {
	RunLabel        string    `json:"run_label"`
	StartUTC        time.Time `json:"start_utc"`
	EndUTC          time.Time `json:"end_utc"`
	HarnessCommit   string    `json:"harness_commit"`
	MwanBinaryHash  string    `json:"mwan_binary_hash"`
	ConfigHash      string    `json:"config_hash"`
	OVSVersion      string    `json:"ovs_version"`
	FirmwareVersion string    `json:"firmware_version"`
	LabFileHash     string    `json:"lab_file_hash"`
}

// CanReuseCachedStep checks whether a cached step result belongs to the exact
// same harness commit, binary, configuration, OVS version, firmware version,
// and lab file.
//
// It returns false whenever any identity field is blank or differs.
//
// Example:
//
//	When cached.ConfigHash is "aaa" and current.ConfigHash is "bbb",
//	CanReuseCachedStep returns false and forces a fresh step run.
func CanReuseCachedStep(cached RunIdentity, current RunIdentity) bool {
	if hasBlankIdentityField(cached) || hasBlankIdentityField(current) {
		return false
	}

	return cached.HarnessCommit == current.HarnessCommit &&
		cached.MwanBinaryHash == current.MwanBinaryHash &&
		cached.ConfigHash == current.ConfigHash &&
		cached.OVSVersion == current.OVSVersion &&
		cached.FirmwareVersion == current.FirmwareVersion &&
		cached.LabFileHash == current.LabFileHash
}

func hasBlankIdentityField(identity RunIdentity) bool {
	return strings.TrimSpace(identity.HarnessCommit) == "" ||
		strings.TrimSpace(identity.MwanBinaryHash) == "" ||
		strings.TrimSpace(identity.ConfigHash) == "" ||
		strings.TrimSpace(identity.OVSVersion) == "" ||
		strings.TrimSpace(identity.FirmwareVersion) == "" ||
		strings.TrimSpace(identity.LabFileHash) == ""
}

// CheckResult stores one check outcome and whether it is required to pass.
type CheckResult struct {
	Name     string      `json:"name"`
	Status   CheckStatus `json:"status"`
	Required bool        `json:"required"`
	Detail   string      `json:"detail,omitempty"`
}

// RunResult aggregates check outcomes, cleanup state, and run identity.
type RunResult struct {
	Identity         RunIdentity   `json:"identity"`
	Checks           []CheckResult `json:"checks"`
	CleanupSucceeded bool          `json:"cleanup_succeeded"`
	StoppedEarly     bool          `json:"stopped_early"`
}

// Passed returns true only when the run finished, cleanup succeeded, and
// every required check has status pass.
//
// It treats StoppedEarly, failed cleanup, StatusFail, and StatusNotMeasured
// on any required check as failures.
//
// Example:
//
//	A run with CleanupSucceeded true and one required check at
//	"not_measured" returns false so ExitCode returns 1.
func (r RunResult) Passed() bool {
	if r.StoppedEarly || !r.CleanupSucceeded {
		return false
	}

	for _, check := range r.Checks {
		if check.Required && check.Status != StatusPass {
			return false
		}
	}

	return true
}

// ExitCode returns 0 only when Passed is true and 1 in every other case.
//
// It ensures stopped runs, failed cleanup, failed checks, and unmeasured
// required checks all terminate with a nonzero process exit code.
//
// Example:
//
//	A run with StoppedEarly set to true returns exit code 1.
func (r RunResult) ExitCode() int {
	if r.Passed() {
		return 0
	}

	return 1
}
