package gateway

import (
	"crypto/ed25519"
	"crypto/rand"
	"errors"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/knownhosts"
)

func TestHostKeyAlgorithmsIPv6KnownHosts(t *testing.T) {
	t.Parallel()

	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatalf("GenerateKey: %v", err)
	}

	sshPub, err := ssh.NewPublicKey(pub)
	if err != nil {
		t.Fatalf("NewPublicKey: %v", err)
	}

	const ipv6Host = "3d06:bad:b01:300::f251"
	const nonCanonicalIPv6 = "3d06:0bad:0b01:0300::f251"

	cases := []struct {
		name      string
		entryLine string
		sshHost   string
		port      int
	}{
		{
			name:      "unhashed ipv6 port 22",
			entryLine: knownhosts.Line([]string{ipv6Host}, sshPub),
			sshHost:   ipv6Host,
			port:      22,
		},
		{
			name: "hashed ipv6 port 22",
			entryLine: knownhosts.HashHostname(ipv6Host) + " " + strings.TrimSpace(
				string(ssh.MarshalAuthorizedKey(sshPub)),
			),
			sshHost: ipv6Host,
			port:    22,
		},
		{
			name:      "bracketed ssh host input",
			entryLine: knownhosts.Line([]string{ipv6Host}, sshPub),
			sshHost:   "[" + ipv6Host + "]",
			port:      22,
		},
		{
			name:      "non-canonical ipv6 ssh host input",
			entryLine: knownhosts.Line([]string{ipv6Host}, sshPub),
			sshHost:   nonCanonicalIPv6,
			port:      22,
		},
		{
			name:      "bracketed ipv6 non-default port",
			entryLine: knownhosts.Line([]string{"[" + ipv6Host + "]:2222"}, sshPub),
			sshHost:   ipv6Host,
			port:      2222,
		},
	}

	for _, tc := range cases {
		t.Run(
			tc.name,
			func(t *testing.T) {
				t.Parallel()

				khPath := filepath.Join(t.TempDir(), "known_hosts")
				if err := os.WriteFile(khPath, []byte(tc.entryLine+"\n"), 0o600); err != nil {
					t.Fatalf("write known_hosts: %v", err)
				}

				client := &Client{
					ssh: SSHConfig{
						Host:           tc.sshHost,
						Port:           tc.port,
						User:           "ubuntu",
						KnownHostsPath: khPath,
					},
					logger: slog.New(slog.DiscardHandler),
				}

				callback, resolvedPath, err := client.knownHostsCallback()
				if err != nil {
					t.Fatalf("knownHostsCallback: %v", err)
				}

				addr := net.JoinHostPort(
					normalizeSSHHost(client.ssh.Host),
					strconv.Itoa(client.ssh.Port),
				)
				algos, err := client.hostKeyAlgorithms(callback, resolvedPath, addr)
				if err != nil {
					t.Fatalf("hostKeyAlgorithms(%s): %v", addr, err)
				}

				if len(algos) != 1 || algos[0] != ssh.KeyAlgoED25519 {
					t.Fatalf("algos = %v, want [%s]", algos, ssh.KeyAlgoED25519)
				}
			},
		)
	}
}

func TestHostKeyAlgorithmsMissingIncludesPath(t *testing.T) {
	t.Parallel()

	khPath := filepath.Join(t.TempDir(), "known_hosts")
	if err := os.WriteFile(khPath, []byte(""), 0o600); err != nil {
		t.Fatalf("write empty known_hosts: %v", err)
	}

	client := &Client{
		ssh: SSHConfig{
			Host:           "3d06:bad:b01:300::f251",
			Port:           22,
			User:           "ubuntu",
			KnownHostsPath: khPath,
		},
		logger: slog.New(slog.DiscardHandler),
	}

	callback, resolvedPath, err := client.knownHostsCallback()
	if err != nil {
		t.Fatalf("knownHostsCallback: %v", err)
	}

	addr := net.JoinHostPort(normalizeSSHHost(client.ssh.Host), strconv.Itoa(client.ssh.Port))
	_, err = client.hostKeyAlgorithms(callback, resolvedPath, addr)
	if !errors.Is(err, errSSHHostUnknown) {
		t.Fatalf("err = %v, want %v", err, errSSHHostUnknown)
	}

	if !strings.Contains(err.Error(), khPath) {
		t.Fatalf("err %q does not include known_hosts path %q", err.Error(), khPath)
	}
}
