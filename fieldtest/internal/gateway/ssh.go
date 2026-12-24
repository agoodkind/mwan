package gateway

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
	"golang.org/x/crypto/ssh/knownhosts"
)

const (
	envSSHAuthSock = "SSH_AUTH_SOCK"
	sshDirName     = ".ssh"
	knownHostsName = "known_hosts"
)

var (
	errSSHHostMissing = errors.New("ssh host is required")
	errSSHUserMissing = errors.New("ssh user is required")
	errSSHPortInvalid = errors.New("ssh port must be positive")
	errSSHAuthMissing = errors.New("provide --ssh-key or set SSH_AUTH_SOCK")
)

// SSHConfig holds explicit SSH connection
// arguments without string target parsing.
type SSHConfig struct {
	Host           string
	Port           int
	User           string
	KeyPath        string
	KnownHostsPath string
}

func (c *Client) runSSH(
	ctx context.Context,
	stdin []byte,
	remoteArgs ...string,
) ([]byte, error) {
	if err := c.validateSSHConfig(); err != nil {
		return nil, err
	}

	authMethods, closeAgent, err := c.sshAuthMethods(ctx)
	if err != nil {
		return nil, err
	}
	defer closeAgent()

	hostKeyCallback, err := c.knownHostsCallback()
	if err != nil {
		return nil, err
	}

	addr := net.JoinHostPort(c.ssh.Host, strconv.Itoa(c.ssh.Port))
	cfg := &ssh.ClientConfig{
		Config:            ssh.Config{},
		User:              c.ssh.User,
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCallback,
		BannerCallback:    nil,
		ClientVersion:     "",
		HostKeyAlgorithms: nil,
		Timeout:           sshTimeout,
	}

	dialCtx, cancel := context.WithTimeout(ctx, sshTimeout)
	defer cancel()

	var dialer net.Dialer
	dialer.Timeout = sshTimeout
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		c.logger.Error("ssh tcp dial failed", "addr", addr, "err", err)

		return nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		c.logger.Error("ssh handshake failed", "addr", addr, "err", err)

		return nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}

	client := ssh.NewClient(sshConn, chans, reqs)
	defer func() {
		_ = client.Close()
	}()

	return c.runSession(client, addr, stdin, remoteArgs)
}

func (c *Client) validateSSHConfig() error {
	if c.ssh.Host == "" {
		c.logger.Error("ssh host missing", "err", errSSHHostMissing)

		return errSSHHostMissing
	}

	if c.ssh.User == "" {
		c.logger.Error("ssh user missing", "err", errSSHUserMissing)

		return errSSHUserMissing
	}

	if c.ssh.Port <= 0 {
		c.logger.Error("ssh port invalid", "port", c.ssh.Port, "err", errSSHPortInvalid)

		return errSSHPortInvalid
	}

	return nil
}

func (c *Client) runSession(
	client *ssh.Client,
	addr string,
	stdin []byte,
	remoteArgs []string,
) ([]byte, error) {
	session, err := client.NewSession()
	if err != nil {
		c.logger.Error("open ssh session failed", "err", err)

		return nil, fmt.Errorf("open ssh session: %w", err)
	}

	defer func() {
		_ = session.Close()
	}()

	if stdin != nil {
		session.Stdin = bytes.NewReader(stdin)
	}

	var stdout bytes.Buffer
	var stderr bytes.Buffer
	session.Stdout = &stdout
	session.Stderr = &stderr

	command := strings.Join(remoteArgs, " ")
	if err := session.Run(command); err != nil {
		c.logger.Error("ssh command failed", "addr", addr, "stderr", stderr.String(), "err", err)

		return nil, fmt.Errorf("ssh %s (%s): %w", addr, stderr.String(), err)
	}

	return stdout.Bytes(), nil
}

func (c *Client) sshAuthMethods(ctx context.Context) ([]ssh.AuthMethod, func(), error) {
	if c.ssh.KeyPath != "" {
		raw, err := os.ReadFile(c.ssh.KeyPath)
		if err != nil {
			c.logger.Error("read ssh key failed", "path", c.ssh.KeyPath, "err", err)

			return nil, func() {}, fmt.Errorf("read ssh key %s: %w", c.ssh.KeyPath, err)
		}

		signer, err := ssh.ParsePrivateKey(raw)
		if err != nil {
			c.logger.Error("parse ssh key failed", "path", c.ssh.KeyPath, "err", err)

			return nil, func() {}, fmt.Errorf("parse ssh key %s: %w", c.ssh.KeyPath, err)
		}

		return []ssh.AuthMethod{ssh.PublicKeys(signer)}, func() {}, nil
	}

	sockPath := os.Getenv(envSSHAuthSock)
	if sockPath == "" {
		c.logger.Error("ssh auth missing", "err", errSSHAuthMissing)

		return nil, func() {}, errSSHAuthMissing
	}

	var dialer net.Dialer
	agentConn, err := dialer.DialContext(ctx, "unix", sockPath)
	if err != nil {
		c.logger.Error("connect ssh agent failed", "path", sockPath, "err", err)

		return nil, func() {}, fmt.Errorf("connect ssh agent %s: %w", sockPath, err)
	}

	cleanup := func() {
		_ = agentConn.Close()
	}

	return []ssh.AuthMethod{
		ssh.PublicKeysCallback(agent.NewClient(agentConn).Signers),
	}, cleanup, nil
}

func (c *Client) knownHostsCallback() (ssh.HostKeyCallback, error) {
	path := c.ssh.KnownHostsPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			c.logger.Error("resolve home dir for known_hosts failed", "err", err)

			return nil, fmt.Errorf("resolve home dir: %w", err)
		}

		path = filepath.Join(home, sshDirName, knownHostsName)
	}

	callback, err := knownhosts.New(path)
	if err != nil {
		c.logger.Error("load known_hosts failed", "path", path, "err", err)

		return nil, fmt.Errorf("load known_hosts %s: %w", path, err)
	}

	return callback, nil
}
