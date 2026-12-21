// Package configstate computes configuration fingerprints for the agent
// RPC and gateway commands.
package configstate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"sort"
	"strings"
)

// State contains the gateway configuration hash and file manifest.
type State struct {
	ConfigHash     string `json:"config_hash"`
	ConfigManifest string `json:"config_manifest"`
}

// Read computes the SHA-256 configuration hash and per-file manifest for the
// gRPC GetConfigState handler and gateway inspection commands.
//
// Passing an empty root inspects the live host paths under /etc/mwan,
// /etc/iproute2, /etc/sysctl.d, /etc/wpa_supplicant, and systemd-networkd
// directories; a non-empty root prefixes those paths for tests or chroots.
// Read sorts all discovered files, skips unreadable paths or directories,
// and hashes each path and its raw bytes separated by a NUL byte into
// State.ConfigHash while recording "<sha256>  <path>" lines in
// State.ConfigManifest.
//
// Example:
//
//	Input:  empty root during mwan-cli status against /etc/mwan
//	Output: composite SHA-256 ConfigHash and per-file ConfigManifest.
func Read(root string) State {
	composite := sha256.New()
	var manifest strings.Builder

	for _, filePath := range criticalPaths(root) {
		data, err := os.ReadFile(filePath)
		if err != nil {
			continue
		}

		sum := sha256.Sum256(data)
		fileSum := hex.EncodeToString(sum[:])
		manifest.WriteString(fileSum)
		manifest.WriteString("  ")
		manifest.WriteString(filePath)
		manifest.WriteByte('\n')
		_, _ = composite.Write([]byte(filePath))
		_, _ = composite.Write([]byte{0})
		_, _ = composite.Write(data)
	}

	return State{
		ConfigHash:     hex.EncodeToString(composite.Sum(nil)),
		ConfigManifest: manifest.String(),
	}
}

// Expanding globs on every read includes newly created configuration files.
func criticalPaths(root string) []string {
	var paths []string
	add := func(p string) { paths = append(paths, p) }
	add(filepath.Join(root, "/etc/mwan/mwan.env"))
	add(filepath.Join(root, "/etc/mwan/config.toml"))
	add(filepath.Join(root, "/etc/mwan/network.json"))
	add(filepath.Join(root, "/etc/iproute2/rt_tables"))
	add(filepath.Join(root, "/etc/sysctl.d/99-mwan.conf"))
	add(filepath.Join(root, "/etc/wpa_supplicant/wpa_supplicant.conf"))

	for _, g := range []string{
		"/etc/systemd/network/*",
		"/etc/networkd-dispatcher/routable.d/*",
	} {
		matches, err := filepath.Glob(filepath.Join(root, g))
		if err != nil {
			continue
		}

		for _, matchPath := range matches {
			st, err := os.Stat(matchPath)
			if err != nil || st.IsDir() {
				continue
			}

			add(matchPath)
		}
	}

	sort.Strings(paths)

	return paths
}
