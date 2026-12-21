// Package configstate computes configuration fingerprints for the agent
// RPC and gateway commands.
package configstate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

const (
	defaultConfigPath  = "/etc/mwan/config.toml"
	defaultNetworkPath = "/etc/mwan/network.json"
)

// State contains the gateway configuration hash and file manifest.
type State struct {
	ConfigHash     string `json:"config_hash"`
	ConfigManifest string `json:"config_manifest"`
}

// Read computes the SHA-256 configuration hash and per-file manifest for the
// gRPC GetConfigState handler and gateway inspection commands.
//
// Read includes configPath and networkPath (defaulting empty values to
// /etc/mwan/config.toml and /etc/mwan/network.json) alongside the host files
// under /etc/mwan/mwan.env, /etc/iproute2, /etc/sysctl.d, /etc/wpa_supplicant,
// and systemd-networkd directories. Read sorts and deduplicates all discovered
// files, skips unreadable paths or directories, and hashes each path and its
// raw bytes separated by a NUL byte into State.ConfigHash while recording
// "<sha256>  <path>" lines in State.ConfigManifest.
//
// Example:
//
//	Input:  active config path /etc/mwan/config.toml and network path /etc/mwan/network.json
//	Output: composite SHA-256 ConfigHash and per-file ConfigManifest.
func Read(configPath string, networkPath string) State {
	composite := sha256.New()
	var manifest strings.Builder

	for _, filePath := range criticalPaths(configPath, networkPath) {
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
func criticalPaths(configPath string, networkPath string) []string {
	if configPath == "" {
		configPath = defaultConfigPath
	}

	if networkPath == "" {
		networkPath = defaultNetworkPath
	}

	paths := []string{
		configPath,
		networkPath,
		"/etc/mwan/mwan.env",
		"/etc/iproute2/rt_tables",
		"/etc/sysctl.d/99-mwan.conf",
		"/etc/wpa_supplicant/wpa_supplicant.conf",
	}

	for _, pattern := range []string{
		"/etc/systemd/network/*",
		"/etc/networkd-dispatcher/routable.d/*",
	} {
		matches, err := filepath.Glob(pattern)
		if err != nil {
			continue
		}

		for _, matchPath := range matches {
			st, err := os.Stat(matchPath)
			if err != nil || st.IsDir() {
				continue
			}

			paths = append(paths, matchPath)
		}
	}

	sort.Strings(paths)

	return slices.Compact(paths)
}
