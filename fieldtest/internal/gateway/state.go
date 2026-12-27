package gateway

import (
	"errors"

	"golang.org/x/crypto/ssh"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errDaemonMissing = errors.New(
	"mwan-daemon systemd unit is missing on the gateway; install mwan-daemon first",
)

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
