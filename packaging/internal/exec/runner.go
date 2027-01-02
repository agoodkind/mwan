// Package execrunner runs external packaging
// commands such as git, dpkg-deb, tar, cmake, and
// apt-get.
package execrunner

import (
	"bytes"
	"context"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"

	"golang.org/x/sys/execabs"
)

const (
	envPathName   = "PATH"
	envPathPrefix = "PATH="
)

// Runner executes subprocesses through
// execabs.CommandContext.
type Runner struct{}

// NewRunner creates a subprocess command runner.
//
// Callstack: start > [exec runner] > packaging
//
// Called by:
//
//	main (cmd/ovspatch/main.go)
//	main (wanconfigstack/main.go)
//
// What it does:
//  1. Returns a stateless Runner that invokes
//     host executables via execabs.
//
// Example:
//
//	ovspatch passes NewRunner() to run git and
//	dpkg-deb during patch verification.
func NewRunner() *Runner {
	return &Runner{}
}

// Run executes name with args in dir and returns
// captured stdout bytes.
//
// Callstack: packaging > [exec runner] > OS
//
// Called by:
//
//	Patcher.PrepareTree (ovspatch/apply.go)
//	Patcher.VerifyUpstream (ovspatch/verify.go)
//
// Calls:
//   - execabs.CommandContext
//
// What it does:
//  1. Builds a command with dir and env, adding
//     the current PATH when env omits PATH=.
//  2. Captures stdout and stderr buffers.
//  3. Logs stderr and returns a wrapped error if
//     the command exits non-zero.
//
// Example:
//
//	name: "git", args: ["write-tree"] -> tree hash.
func (r *Runner) Run(
	ctx context.Context,
	dir string,
	env []string,
	name string,
	args ...string,
) ([]byte, error) {
	cmd := execabs.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	if len(env) > 0 {
		cmd.Env = withPathEnv(env)
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr

	if err := cmd.Run(); err != nil {
		slog.ErrorContext(
			ctx,
			"external command failed",
			"cmd",
			name,
			"args",
			args,
			"stderr",
			strings.TrimSpace(stderr.String()),
			"err",
			err,
		)

		return nil, fmt.Errorf(
			"%s %s: %w: %s",
			name,
			strings.Join(args, " "),
			err,
			strings.TrimSpace(stderr.String()),
		)
	}

	return stdout.Bytes(), nil
}

// RunStreaming executes name with args in dir and
// streams output to stdout and stderr.
//
// Callstack: wanconfigstack > [exec runner] > OS
//
// Called by:
//
//	builder.run (wanconfigstack/exec.go)
//
// Calls:
//   - execabs.CommandContext
//
// What it does:
//  1. Starts name with args inside dir using the
//     current process environment plus env.
//  2. Streams command output directly to stdout
//     and stderr.
//  3. Logs and wraps any non-zero exit error.
//
// Example:
//
//	name: "cmake", args: ["--build", "."] streams
//	compiler diagnostics to container stderr.
func (r *Runner) RunStreaming(
	ctx context.Context,
	dir string,
	env []string,
	stdout io.Writer,
	stderr io.Writer,
	name string,
	args ...string,
) error {
	cmd := execabs.CommandContext(ctx, name, args...)
	cmd.Dir = dir
	cmd.Env = append(os.Environ(), env...)
	cmd.Stdout = stdout
	cmd.Stderr = stderr

	if err := cmd.Run(); err != nil {
		slog.ErrorContext(ctx, "streaming command failed", "cmd", name, "args", args, "err", err)

		return fmt.Errorf("%s %s: %w", name, strings.Join(args, " "), err)
	}

	return nil
}

func withPathEnv(env []string) []string {
	for _, entry := range env {
		if strings.HasPrefix(entry, envPathPrefix) {
			return append([]string(nil), env...)
		}
	}

	out := make([]string, 0, len(env)+1)
	out = append(out, envPathPrefix+os.Getenv(envPathName))
	out = append(out, env...)

	return out
}
