package main

import (
	"context"
	"errors"
	"fmt"
	"log/slog"
	"strings"
)

type program int

const (
	programAptGet program = iota
	programApkg
	programCmake
	programSysrepoctl
	programRousette
)

const (
	aptGetPath     = "apt-get"
	apkgPath       = buildRoot + "/apkg-venv/bin/apkg"
	cmakePath      = "cmake"
	sysrepoctlPath = "/usr/bin/sysrepoctl"
	rousettePath   = stackPrefix + "/bin/rousette"
)

var errUnknownProgram = errors.New("unknown program")

// Fixed program identifiers prevent input from selecting an executable.
func (p program) path() (string, error) {
	switch p {
	case programAptGet:
		return aptGetPath, nil
	case programApkg:
		return apkgPath, nil
	case programCmake:
		return cmakePath, nil
	case programSysrepoctl:
		return sysrepoctlPath, nil
	case programRousette:
		return rousettePath, nil
	}

	return "", errUnknownProgram
}

type command struct {
	program program
	args    []string
	dir     string
	env     []string
}

func cmd(p program, args ...string) command {
	return command{program: p, args: args, dir: "", env: nil}
}

func (c command) in(dir string) command {
	c.dir = dir

	return c
}

func (c command) with(env ...string) command {
	c.env = append(c.env, env...)

	return c
}

func (b *builder) fail(ctx context.Context, msg string, err error, attrs ...slog.Attr) error {
	b.log.LogAttrs(
		ctx,
		slog.LevelError,
		"wanconfigstack: "+msg,
		append(attrs, slog.Any("err", err))...,
	)

	return fmt.Errorf("%s: %w", msg, err)
}

// Preserve compiler and packaging diagnostics in the container's stderr.
func (b *builder) run(ctx context.Context, cmdSpec command) error {
	argv := strings.Join(cmdSpec.args, " ")
	progPath, err := cmdSpec.program.path()
	if err != nil {
		return b.fail(ctx, "resolve program", err)
	}

	b.log.InfoContext(
		ctx,
		"wanconfigstack: run",
		"program",
		progPath,
		"args",
		argv,
		"dir",
		cmdSpec.dir,
	)
	if err := b.runner.RunStreaming(
		ctx,
		cmdSpec.dir,
		cmdSpec.env,
		b.stderr,
		b.stderr,
		progPath,
		cmdSpec.args...,
	); err != nil {
		return b.fail(
			ctx,
			"command failed",
			err,
			slog.String("program", progPath),
			slog.String("args", argv),
		)
	}

	return nil
}

func (b *builder) runAll(ctx context.Context, commands ...command) error {
	for _, c := range commands {
		if err := b.run(ctx, c); err != nil {
			return err
		}
	}

	return nil
}
