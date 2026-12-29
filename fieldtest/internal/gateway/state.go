package gateway

import (
	"errors"
	"fmt"
	"strings"

	"golang.org/x/crypto/ssh"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errDaemonMissing = errors.New(
	"mwan-daemon systemd unit is missing on the gateway; install mwan-daemon first",
)

var errDaemonPIDChanged = errors.New("mwan-daemon MainPID changed or cleared during SIGHUP reload")

// gatewayState records the gateway config files
// and service state before an install. A nil byte
// slice marks an absent file. A non-empty
// extraBridge identifies an OVS bridge created
// during the test that applyState deletes.
type gatewayState struct {
	config      runner.GatewayConfig
	running     bool
	extraBridge string
}

func (s *remoteShell) readState() (gatewayState, error) {
	var state gatewayState

	installed, err := s.test("systemctl", "cat", daemonUnit)
	if err != nil {
		return state, err
	}

	if !installed {
		s.logger.Error("mwan-daemon unit missing on gateway", "err", errDaemonMissing)

		return state, errDaemonMissing
	}

	if state.config.NetworkJSON, err = s.readFile(networkJSONPath); err != nil {
		return state, err
	}

	if state.config.ConfigTOML, err = s.readFile(configTOMLPath); err != nil {
		return state, err
	}

	state.running, err = s.test("systemctl", "is-active", "--quiet", daemonUnit)

	return state, err
}

func (s *remoteShell) applyState(state gatewayState) error {
	if _, err := s.run(nil, "sudo", "mkdir", "-p", configDir); err != nil {
		return err
	}

	if err := s.writeFile(networkJSONPath, state.config.NetworkJSON); err != nil {
		return err
	}

	if err := s.writeFile(configTOMLPath, state.config.ConfigTOML); err != nil {
		return err
	}

	if state.extraBridge != "" {
		if err := s.deleteBridge(state.extraBridge); err != nil {
			return err
		}
	}

	if state.running {
		return s.restartDaemon()
	}

	return s.stopDaemon()
}

func (s *remoteShell) stopDaemon() error {
	_, err := s.run(nil, "sudo", "systemctl", "stop", daemonUnit)

	return err
}

func (s *remoteShell) restartDaemon() error {
	_, err := s.run(nil, "sudo", "systemctl", "restart", daemonUnit)

	return err
}

func (s *remoteShell) daemonMainPID() (string, error) {
	out, err := s.run(nil, "sudo", "systemctl", "show", "-p", "MainPID", "--value", daemonUnit)
	if err != nil {
		return "", err
	}

	return strings.TrimSpace(string(out)), nil
}

func (s *remoteShell) reloadDaemon(config *runner.GatewayConfig) error {
	beforePID, err := s.daemonMainPID()
	if err != nil {
		return err
	}

	if beforePID == "" || beforePID == "0" {
		s.logger.Error(
			"mwan-daemon not running before reload",
			"pid",
			beforePID,
			"err",
			errDaemonPIDChanged,
		)

		return fmt.Errorf("%w: before=%q", errDaemonPIDChanged, beforePID)
	}

	if err := s.writeReloadConfig(config); err != nil {
		return err
	}

	if _, err := s.run(nil, "sudo", "systemctl", "reload", daemonUnit); err != nil {
		return err
	}

	afterPID, err := s.daemonMainPID()
	if err != nil {
		return err
	}

	if afterPID != beforePID {
		s.logger.Error(
			"mwan-daemon MainPID changed across SIGHUP reload",
			"before_pid",
			beforePID,
			"after_pid",
			afterPID,
			"err",
			errDaemonPIDChanged,
		)

		return fmt.Errorf("%w: before=%s after=%s", errDaemonPIDChanged, beforePID, afterPID)
	}

	return nil
}

func (s *remoteShell) checkNetwork(networkJSON []byte) (string, error) {
	rawPath, err := s.run(nil, "mktemp", "/tmp/mwan-check-XXXXXX.json")
	if err != nil {
		return "", err
	}

	tmpPath := strings.TrimSpace(string(rawPath))
	defer func() {
		_, _ = s.runQuiet(nil, "rm", "-f", tmpPath)
	}()

	if _, err := s.run(networkJSON, "tee", tmpPath); err != nil {
		return "", err
	}

	out, err := s.runQuiet(nil, daemonBinPath, "check-network", tmpPath, yangSchemaDir)
	if err != nil {
		return string(out), err
	}

	return string(out), nil
}

func (s *remoteShell) writeReloadConfig(config *runner.GatewayConfig) error {
	if config == nil {
		return nil
	}

	if len(config.NetworkJSON) > 0 {
		if err := s.writeFile(networkJSONPath, config.NetworkJSON); err != nil {
			return err
		}
	}

	if len(config.ConfigTOML) > 0 {
		return s.writeFile(configTOMLPath, config.ConfigTOML)
	}

	return nil
}

func (s *remoteShell) killDaemon() error {
	_, err := s.run(
		nil,
		"sudo",
		"systemctl",
		"kill",
		"-s",
		"SIGKILL",
		"--kill-whom=main",
		daemonUnit,
	)

	return err
}

func (s *remoteShell) restartOVS() error {
	_, err := s.run(nil, "sudo", "systemctl", "restart", ovsVSwitchdUnit)

	return err
}

func (s *remoteShell) freezeDaemon() error {
	_, err := s.run(
		nil,
		"sudo",
		"systemctl",
		"kill",
		"-s",
		"SIGSTOP",
		"--kill-whom=main",
		daemonUnit,
	)

	return err
}

func (s *remoteShell) thawDaemon() error {
	_, err := s.run(
		nil,
		"sudo",
		"systemctl",
		"kill",
		"-s",
		"SIGCONT",
		"--kill-whom=main",
		daemonUnit,
	)

	return err
}

// readFile returns nil when path is absent and a
// non-nil byte slice when path exists.
func (s *remoteShell) readFile(path string) ([]byte, error) {
	exists, err := s.test("sudo", "test", "-e", path)
	if err != nil || !exists {
		return nil, err
	}

	data, err := s.run(nil, "sudo", "cat", path)
	if err != nil {
		return nil, err
	}

	return append([]byte{}, data...), nil
}

// writeFile deletes path when data is nil.
func (s *remoteShell) writeFile(path string, data []byte) error {
	if data == nil {
		_, err := s.run(nil, "sudo", "rm", "-f", path)

		return err
	}

	_, err := s.run(data, "sudo", "tee", path)

	return err
}

// test reports whether a remote command exits
// with status 0. A non-zero exit returns false
// without an error, while SSH failures return an
// error.
func (s *remoteShell) test(args ...string) (bool, error) {
	_, err := s.runQuiet(nil, args...)
	if err == nil {
		return true, nil
	}

	if _, exited := errors.AsType[*ssh.ExitError](err); exited {
		return false, nil
	}

	return false, err
}
