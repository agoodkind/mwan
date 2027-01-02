package gateway

import (
	"bytes"
	"context"
	"crypto/ed25519"
	"errors"
	"fmt"
	"log/slog"
	"net"
	"net/netip"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"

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
	errSSHHostUnknown = errors.New(
		"gateway host key is missing from known_hosts; connect once with ssh to add it",
	)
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

// remoteShell runs commands on the gateway over
// one SSH connection.
type remoteShell struct {
	client *ssh.Client
	addr   string
	logger *slog.Logger
}

// openShell opens one SSH connection to the
// gateway. Each setup step runs all commands on
// that connection to avoid opening many rapid
// SSH connections.
func (c *Client) openShell(ctx context.Context) (*remoteShell, func(), error) {
	return c.openShellFor(ctx, sshSessionTimeout)
}

func (c *Client) openShellFor(
	ctx context.Context,
	lifetime time.Duration,
) (*remoteShell, func(), error) {
	if err := c.validateSSHConfig(); err != nil {
		return nil, nil, err
	}

	authMethods, closeAgent, err := c.sshAuthMethods(ctx)
	if err != nil {
		return nil, nil, err
	}
	defer closeAgent()

	hostKeyCallback, knownHostsPath, err := c.knownHostsCallback()
	if err != nil {
		return nil, nil, err
	}

	host := normalizeSSHHost(c.ssh.Host)
	addr := net.JoinHostPort(host, strconv.Itoa(c.ssh.Port))

	algorithms, err := c.hostKeyAlgorithms(hostKeyCallback, knownHostsPath, addr)
	if err != nil {
		return nil, nil, err
	}

	cfg := &ssh.ClientConfig{
		Config:            ssh.Config{},
		User:              c.ssh.User,
		Auth:              authMethods,
		HostKeyCallback:   hostKeyCallback,
		BannerCallback:    nil,
		ClientVersion:     "",
		HostKeyAlgorithms: algorithms,
		Timeout:           sshDialTimeout,
	}

	dialCtx, cancel := context.WithTimeout(ctx, sshDialTimeout)
	defer cancel()

	var dialer net.Dialer
	dialer.Timeout = sshDialTimeout
	rawConn, err := dialer.DialContext(dialCtx, "tcp", addr)
	if err != nil {
		c.logger.Error("ssh tcp dial failed", "addr", addr, "err", err)

		return nil, nil, fmt.Errorf("ssh dial %s: %w", addr, err)
	}

	// The ssh package does not accept a context.
	// Closing rawConn aborts a stalled handshake or
	// remote command.
	sessionCtx, cancelSession := context.WithTimeout(ctx, lifetime)
	stopWatch := context.AfterFunc(sessionCtx, func() { _ = rawConn.Close() })
	closeShell := func() {
		stopWatch()
		cancelSession()

		_ = rawConn.Close()
	}

	sshConn, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		closeShell()
		c.logger.Error("ssh handshake failed", "addr", addr, "err", err)

		return nil, nil, fmt.Errorf("ssh handshake %s: %w", addr, err)
	}

	shell := &remoteShell{
		client: ssh.NewClient(sshConn, chans, reqs),
		addr:   addr,
		logger: c.logger,
	}

	return shell, closeShell, nil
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

func normalizeSSHHost(raw string) string {
	trimmed := strings.TrimSpace(raw)
	if strings.HasPrefix(trimmed, "[") && strings.HasSuffix(trimmed, "]") {
		trimmed = trimmed[1 : len(trimmed)-1]
	}

	if parsed, err := netip.ParseAddr(trimmed); err == nil {
		return parsed.String()
	}

	return trimmed
}

func (c *Client) knownHostsCallback() (ssh.HostKeyCallback, string, error) {
	path := c.ssh.KnownHostsPath
	if path == "" {
		home, err := os.UserHomeDir()
		if err != nil {
			c.logger.Error("resolve home dir for known_hosts failed", "err", err)

			return nil, "", fmt.Errorf("resolve home dir: %w", err)
		}

		path = filepath.Join(home, sshDirName, knownHostsName)
	}

	callback, err := knownhosts.New(path)
	if err != nil {
		c.logger.Error("load known_hosts failed", "path", path, "err", err)

		return nil, "", fmt.Errorf("load known_hosts %s: %w", path, err)
	}

	return callback, path, nil
}

// hostKeyAlgorithms returns the key types that
// known_hosts stores for addr. Without this list,
// the server can offer a type that known_hosts
// does not store, and the callback rejects it.
func (c *Client) hostKeyAlgorithms(
	callback ssh.HostKeyCallback,
	knownHostsPath string,
	addr string,
) ([]string, error) {
	// Probe the callback with an all-zero key. The
	// rejection error lists every stored key type.
	placeholder, err := ssh.NewPublicKey(ed25519.PublicKey(make([]byte, ed25519.PublicKeySize)))
	if err != nil {
		c.logger.Error("create placeholder key failed", "err", err)

		return nil, fmt.Errorf("create placeholder key: %w", err)
	}

	var remote net.TCPAddr

	checkErr := callback(addr, &remote, placeholder)
	keyErr, ok := errors.AsType[*knownhosts.KeyError](checkErr)
	if !ok {
		c.logger.Error(
			"check known_hosts failed",
			"addr",
			addr,
			"known_hosts",
			knownHostsPath,
			"err",
			checkErr,
		)

		return nil, fmt.Errorf("check known_hosts %s for %s: %w", knownHostsPath, addr, checkErr)
	}

	if len(keyErr.Want) == 0 {
		c.logger.Error(
			"gateway host key missing from known_hosts",
			"addr",
			addr,
			"known_hosts",
			knownHostsPath,
			"err",
			errSSHHostUnknown,
		)

		return nil, fmt.Errorf("%w: %s (file %s)", errSSHHostUnknown, addr, knownHostsPath)
	}

	algorithms := make([]string, 0, len(keyErr.Want))
	for _, known := range keyErr.Want {
		keyType := known.Key.Type()
		if keyType == ssh.KeyAlgoRSA {
			algorithms = append(algorithms, ssh.KeyAlgoRSASHA512, ssh.KeyAlgoRSASHA256)

			continue
		}

		algorithms = append(algorithms, keyType)
	}

	return algorithms, nil
}

func (s *remoteShell) run(stdin []byte, args ...string) ([]byte, error) {
	return s.exec(stdin, false, args...)
}

func (s *remoteShell) runQuiet(stdin []byte, args ...string) ([]byte, error) {
	return s.exec(stdin, true, args...)
}

func (s *remoteShell) exec(stdin []byte, quiet bool, args ...string) ([]byte, error) {
	session, err := s.client.NewSession()
	if err != nil {
		s.logger.Error("open ssh session failed", "err", err)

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

	command := strings.Join(args, " ")
	if err := session.Run(command); err != nil {
		if quiet {
			if _, exited := errors.AsType[*ssh.ExitError](err); exited {
				s.logger.Debug(
					"ssh probe exited non-zero",
					"addr",
					s.addr,
					"command",
					command,
					"stderr",
					stderr.String(),
					"err",
					err,
				)

				return nil, fmt.Errorf("ssh %s (%s): %w", s.addr, stderr.String(), err)
			}
		}

		s.logger.Error("ssh command failed", "addr", s.addr, "stderr", stderr.String(), "err", err)

		return nil, fmt.Errorf("ssh %s (%s): %w", s.addr, stderr.String(), err)
	}

	return stdout.Bytes(), nil
}
