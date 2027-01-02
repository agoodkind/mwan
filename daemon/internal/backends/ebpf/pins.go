//go:build linux

package ebpf

import (
	"errors"
	"fmt"
	"log/slog"
	"os"
	"path/filepath"

	"github.com/cilium/ebpf"
)

const (
	defaultPinDirectory = "/sys/fs/bpf/mwan/npt"
	pinDirectoryMode    = 0o700
	pinIngressName      = "npt_ingress"
	pinEgressName       = "npt_egress"
	pinPoliciesName     = "policies"
)

type pinTarget struct {
	path string
	pin  func(string) error
}

func openPinnedObjects(directory string) (*nptObjects, bool, error) {
	objects, found, err := loadPinnedObjects(directory)
	if err != nil {
		slog.Warn("NPTv6 pinned objects could not be opened", "directory", directory, "err", err)
	}

	return objects, found, err
}

func loadPinnedObjects(directory string) (*nptObjects, bool, error) {
	var opened nptObjects
	var err error
	opened.NptIngress, err = ebpf.LoadPinnedProgram(filepath.Join(directory, pinIngressName), nil)
	if errors.Is(err, os.ErrNotExist) {
		return nil, false, nil
	}

	if err != nil {
		slog.Warn("npt: open pinned program failed", "pin", pinIngressName, "err", err)

		return nil, false, fmt.Errorf("open pinned %s: %w", pinIngressName, err)
	}

	opened.NptEgress, err = ebpf.LoadPinnedProgram(filepath.Join(directory, pinEgressName), nil)
	if err != nil {
		closeErr := opened.Close()
		slog.Warn("npt: open pinned program failed", "pin", pinEgressName, "err", err)

		return nil, false, errors.Join(
			fmt.Errorf("open pinned %s: %w", pinEgressName, err),
			closeErr,
		)
	}

	opened.Policies, err = ebpf.LoadPinnedMap(filepath.Join(directory, pinPoliciesName), nil)
	if err != nil {
		closeErr := opened.Close()
		slog.Warn("npt: open pinned map failed", "pin", pinPoliciesName, "err", err)

		return nil, false, errors.Join(
			fmt.Errorf("open pinned %s: %w", pinPoliciesName, err),
			closeErr,
		)
	}

	return &opened, true, nil
}

var (
	errPinnedProgramMismatch = errors.New("pinned NPTv6 program type or name mismatch")
	errPinnedSchemaMismatch  = errors.New("pinned NPTv6 map has a different schema")
)

func validatePinnedObjects(previous *nptObjects, expected *ebpf.MapInfo) error {
	err := checkPinnedObjects(previous, expected)
	if err != nil {
		slog.Warn("NPTv6 pinned objects failed validation", "err", err)
	}

	return err
}

func checkPinnedObjects(previous *nptObjects, expected *ebpf.MapInfo) error {
	programs := map[string]*ebpf.Program{
		pinIngressName: previous.NptIngress,
		pinEgressName:  previous.NptEgress,
	}
	for name, program := range programs {
		info, err := program.Info()
		if err != nil {
			slog.Warn("npt: inspect pinned program failed", "pin", name, "err", err)

			return fmt.Errorf("inspect pinned %s: %w", name, err)
		}

		if info.Type != ebpf.SchedCLS || info.Name != name {
			slog.Warn("npt: pinned program mismatch", "pin", name, "actual", info.Name)

			return fmt.Errorf(
				"%w: pinned %s is a %s program named %q",
				errPinnedProgramMismatch,
				name,
				info.Type,
				info.Name,
			)
		}
	}

	info, err := previous.Policies.Info()
	if err != nil {
		slog.Warn("npt: inspect pinned map failed", "pin", pinPoliciesName, "err", err)

		return fmt.Errorf("inspect pinned %s: %w", pinPoliciesName, err)
	}

	if info.Name != expected.Name || info.Type != expected.Type ||
		info.KeySize != expected.KeySize ||
		info.ValueSize != expected.ValueSize {
		return fmt.Errorf("%w: %s", errPinnedSchemaMismatch, pinPoliciesName)
	}

	return nil
}

// adoptPinnedObjects opens existing pins as the previous generation.
// A pin inspection failure logs a warning without stopping translator creation
// or the wan role.
func (translator *Translator) adoptPinnedObjects() {
	previous, found, err := openPinnedObjects(translator.pinDirectory)
	if err != nil || !found {
		return
	}

	expected, err := translator.objects.Policies.Info()
	if err == nil {
		err = validatePinnedObjects(previous, expected)
	}

	if err != nil {
		slog.Warn(
			"NPTv6 pinned objects from an earlier start were discarded",
			"directory",
			translator.pinDirectory,
		)
		if closeErr := previous.Close(); closeErr != nil {
			slog.Warn("NPTv6 discarded pinned objects could not be closed", "err", closeErr)
		}

		return
	}

	translator.previous = previous
}

// The previous pinned generation stays open for edge verification until
// replacement succeeds. The next fully successful Reconcile retries a failed
// pin replacement. Successful replacement ends retries. Pin failures log a
// warning without stopping Reconcile or the wan role.
func (translator *Translator) replacePins() {
	if translator.pinsReplaced {
		return
	}

	if err := translator.pinObjects(); err != nil {
		return
	}

	translator.pinsReplaced = true
	if err := translator.closePrevious(); err != nil {
		slog.Warn("NPTv6 previous pinned objects could not be closed", "err", err)
	}
}

func (translator *Translator) pinObjects() error {
	err := translator.replacePinnedObjects()
	if err != nil {
		slog.Warn("NPTv6 pin replacement failed", "directory", translator.pinDirectory, "err", err)
	}

	return err
}

func (translator *Translator) replacePinnedObjects() error {
	if err := os.MkdirAll(translator.pinDirectory, pinDirectoryMode); err != nil {
		slog.Warn("npt: create pin directory failed", "dir", translator.pinDirectory, "err", err)

		return fmt.Errorf("create pin directory: %w", err)
	}

	targets := []pinTarget{
		{filepath.Join(translator.pinDirectory, pinIngressName), translator.objects.NptIngress.Pin},
		{filepath.Join(translator.pinDirectory, pinEgressName), translator.objects.NptEgress.Pin},
		{filepath.Join(translator.pinDirectory, pinPoliciesName), translator.objects.Policies.Pin},
	}
	for _, target := range targets {
		if err := os.Remove(target.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			slog.Warn("npt: remove earlier pin failed", "path", target.path, "err", err)

			return fmt.Errorf("remove earlier pin: %w", err)
		}
	}

	for _, target := range targets {
		if err := target.pin(target.path); err != nil {
			slog.Warn("npt: pin object failed", "path", target.path, "err", err)

			return errors.Join(fmt.Errorf("pin %s: %w", target.path, err), removePins(targets))
		}
	}

	return nil
}

func removePins(targets []pinTarget) error {
	var failures []error

	for _, target := range targets {
		if err := os.Remove(target.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			failures = append(failures, err)
		}
	}

	err := errors.Join(failures...)
	if err != nil {
		slog.Warn("NPTv6 partial pins could not be removed", "err", err)
	}

	return err
}

func (translator *Translator) closePrevious() error {
	if translator.previous == nil {
		return nil
	}

	previous := translator.previous
	translator.previous = nil

	return previous.Close()
}
