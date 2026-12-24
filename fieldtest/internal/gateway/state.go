package gateway

import (
	"errors"

	"golang.org/x/crypto/ssh"

	"goodkind.io/mwan/fieldtest/internal/runner"
)

var errDaemonMissing = errors.New("install mwan-daemon on the gateway first")

// gatewayState is the state that an install
// changes. A nil config field means that the file
// does not exist.
type gatewayState struct {
	config  runner.GatewayConfig
	running bool
}

func (s *remoteShell) readState() (gatewayState, error) {
	var state gatewayState

	installed, err := s.test("systemctl", "cat", daemonUnit)
	if err != nil {
		return state, err
	}

	if !installed {
		s.logger.Error("gateway does not have mwan-daemon", "err", errDaemonMissing)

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

	if state.running {
		return s.restartDaemon()
	}

	_, err := s.run(nil, "sudo", "systemctl", "stop", daemonUnit)

	return err
}

func (s *remoteShell) restartDaemon() error {
	_, err := s.run(nil, "sudo", "systemctl", "restart", daemonUnit)

	return err
}

// readFile returns nil when path does not exist,
// and a non-nil slice when it does.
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

// test reports whether a remote command exits 0.
// Only an SSH failure is an error.
func (s *remoteShell) test(args ...string) (bool, error) {
	_, err := s.run(nil, args...)
	if err == nil {
		return true, nil
	}

	if _, exited := errors.AsType[*ssh.ExitError](err); exited {
		return false, nil
	}

	return false, err
}
