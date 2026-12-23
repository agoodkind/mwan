// Package runner executes external programs directly with an argument list
// and never invokes a shell. It records exit status, duration, and the
// stderr tail for every invocation.
//
// Example:
//
//	ExecRunner runs ["iperf3", "--version"] with a deadline derived from
//	the step duration and returns exit code 0 along with stdout and the
//	last bytes of stderr.
package runner

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"log/slog"
	"os/exec"
	"path/filepath"
	"strings"
	"time"
)

const (
	// DefaultStderrTailBytes is the default number of trailing stderr bytes
	// kept when capturing command output.
	DefaultStderrTailBytes = 4096
)

var (
	errEmptyProgram    = errors.New("program name is required")
	errShellForbidden  = errors.New("shell execution is forbidden; pass program and args directly")
	errProgramBlocked  = errors.New("program is not in the hwtest allowlist")
	errInvalidDuration = errors.New("timeout duration must be positive")
)

var forbiddenShells = map[string]struct{}{
	"sh":   {},
	"bash": {},
	"zsh":  {},
	"dash": {},
	"ash":  {},
}

// CommandSpec describes one direct program execution without a shell.
type CommandSpec struct {
	Program        string
	Args           []string
	Timeout        time.Duration
	StderrTailSize int
}

// CommandResult records the outcome, duration, stdout, and trailing stderr
// of one completed command invocation.
type CommandResult struct {
	Program    string
	Args       []string
	ExitCode   int
	Stdout     string
	StderrTail string
	Duration   time.Duration
}

// Runner executes external programs and returns their recorded outcomes.
type Runner interface {
	Run(ctx context.Context, spec CommandSpec) (CommandResult, error)
}

// ExecRunner runs commands directly using os/exec without a shell.
type ExecRunner struct{}

// NewExecRunner constructs a Runner backed by os/exec.
//
// It performs no I/O and stores no mutable state.
//
// Example:
//
//	ExecRunner executes ["ovs-vsctl", "--version"] directly via execve.
func NewExecRunner() ExecRunner {
	return ExecRunner{}
}

// TimeoutFromDuration computes a remote command deadline from the test
// duration and setup/teardown overhead.
//
// It returns an error when either testDuration or overhead is negative, or
// when their sum is zero.
//
// Example:
//
//	A 600s traffic step with 45s overhead yields a 645s command deadline.
func TimeoutFromDuration(
	testDuration time.Duration,
	overhead time.Duration,
) (time.Duration, error) {
	if testDuration < 0 || overhead < 0 || testDuration+overhead <= 0 {
		slog.Warn("invalid timeout calculation", "test", testDuration, "overhead", overhead)

		return 0, errInvalidDuration
	}

	return testDuration + overhead, nil
}

// Run executes spec.Program with spec.Args under a deadline and captures the
// exit status and stderr tail.
//
// It rejects empty program names, shell binaries (sh, bash, zsh, dash, ash),
// programs outside the allowlist, and non-positive timeouts before spawning
// any child process.
//
// Example:
//
//	Passing Program="bash" returns "shell execution is forbidden; pass
//	program and args directly".
func (ExecRunner) Run(ctx context.Context, spec CommandSpec) (CommandResult, error) {
	if strings.TrimSpace(spec.Program) == "" {
		return CommandResult{}, errEmptyProgram
	}

	base := filepath.Base(spec.Program)
	if _, forbidden := forbiddenShells[base]; forbidden {
		slog.Warn("rejected shell execution", "program", spec.Program)

		return CommandResult{}, fmt.Errorf("%w: %s", errShellForbidden, spec.Program)
	}

	if spec.Timeout <= 0 {
		return CommandResult{}, errInvalidDuration
	}

	tailLimit := spec.StderrTailSize
	if tailLimit <= 0 {
		tailLimit = DefaultStderrTailBytes
	}

	runCtx, cancel := context.WithTimeout(ctx, spec.Timeout)
	defer cancel()

	cmd, err := buildCommand(runCtx, base, spec.Args)
	if err != nil {
		slog.Warn("blocked external program", "program", spec.Program, "err", err)

		return CommandResult{}, err
	}

	var stdoutBuf bytes.Buffer
	var stderrBuf bytes.Buffer
	cmd.Stdout = &stdoutBuf
	cmd.Stderr = &stderrBuf

	started := time.Now()
	err = cmd.Run()
	elapsed := time.Since(started)

	exitCode := 0
	if cmd.ProcessState != nil {
		exitCode = cmd.ProcessState.ExitCode()
	}

	result := CommandResult{
		Program:    spec.Program,
		Args:       spec.Args,
		ExitCode:   exitCode,
		Stdout:     stdoutBuf.String(),
		StderrTail: tailString(stderrBuf.Bytes(), tailLimit),
		Duration:   elapsed,
	}

	if err != nil {
		slog.Warn(
			"command exited with error",
			"program",
			spec.Program,
			"exit_code",
			exitCode,
			"err",
			err,
		)

		return result, fmt.Errorf("run %s (exit %d): %w", spec.Program, exitCode, err)
	}

	return result, nil
}

type allowedProgram string

const (
	progIperf3    allowedProgram = "iperf3"
	progOvsVsctl  allowedProgram = "ovs-vsctl"
	progOvsOfctl  allowedProgram = "ovs-ofctl"
	progOvsAppctl allowedProgram = "ovs-appctl"
	progBirdc     allowedProgram = "birdc"
	progIP        allowedProgram = "ip"
	progTC        allowedProgram = "tc"
	progEthtool   allowedProgram = "ethtool"
)

func buildCommand(ctx context.Context, program string, args []string) (*exec.Cmd, error) {
	slog.Debug("building external command", "program", program, "arg_count", len(args))

	switch allowedProgram(program) {
	case progIperf3:
		return exec.CommandContext(ctx, string(progIperf3), args...), nil
	case progOvsVsctl:
		return exec.CommandContext(ctx, string(progOvsVsctl), args...), nil
	case progOvsOfctl:
		return exec.CommandContext(ctx, string(progOvsOfctl), args...), nil
	case progOvsAppctl:
		return exec.CommandContext(ctx, string(progOvsAppctl), args...), nil
	case progBirdc:
		return exec.CommandContext(ctx, string(progBirdc), args...), nil
	case progIP:
		return exec.CommandContext(ctx, string(progIP), args...), nil
	case progTC:
		return exec.CommandContext(ctx, string(progTC), args...), nil
	case progEthtool:
		return exec.CommandContext(ctx, string(progEthtool), args...), nil
	default:
		slog.Warn("program rejected by allowlist", "program", program)

		return nil, fmt.Errorf("%w: %s", errProgramBlocked, program)
	}
}

func tailString(data []byte, limit int) string {
	if len(data) <= limit {
		return string(data)
	}

	return string(data[len(data)-limit:])
}
