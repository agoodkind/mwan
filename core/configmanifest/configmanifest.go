// Package configmanifest computes SHA-256
// configuration hashes and file manifests.
package configmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"sort"
	"strings"
)

const (
	defaultConfigPath  = "/etc/mwan/config.toml"
	defaultNetworkPath = "/etc/mwan/network.json"
)

// FileReader reads raw file bytes for manifest hashing.
type FileReader interface {
	ReadFile(path string) ([]byte, error)
}

// Globber expands glob patterns into regular file paths.
type Globber interface {
	GlobRegular(pattern string) ([]string, error)
}

// State stores the gateway configuration hash and
// per-file manifest lines.
type State struct {
	ConfigHash     string `json:"config_hash"`
	ConfigManifest string `json:"config_manifest"`
}

// Read computes the composite SHA-256 hash and
// per-file manifest using reader.
//
// Callstack: rpc > [configmanifest] > FileReader
//
// Called by:
//
//	api.GetConfigState (daemon_rpc.go)
//
// Calls:
//   - criticalPaths (configmanifest.go)
//   - FileReader.ReadFile
//
// What it does:
//  1. Collects configPath, networkPath, fixed host
//     paths, and systemd network files when reader
//     implements Globber.
//  2. Sorts and deduplicates paths, skips unreadable
//     entries, and hashes each path and content with
//     a NUL separator into ConfigHash.
//  3. Formats "<sha256>  <path>\n" lines into
//     ConfigManifest.
//
// Example:
//
//	GetConfigState passes active config.toml and
//	network.json paths and receives a deterministic
//	SHA-256 digest and manifest listing.
func Read(
	configPath string,
	networkPath string,
	reader FileReader,
) State {
	composite := sha256.New()
	var manifest strings.Builder

	if reader == nil {
		return State{
			ConfigHash:     hex.EncodeToString(composite.Sum(nil)),
			ConfigManifest: "",
		}
	}

	var globber Globber
	if candidate, ok := reader.(Globber); ok {
		globber = candidate
	}

	for _, filePath := range criticalPaths(configPath, networkPath, globber) {
		data, err := reader.ReadFile(filePath)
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

func criticalPaths(
	configPath string,
	networkPath string,
	globber Globber,
) []string {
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

	if globber != nil {
		for _, pattern := range []string{
			"/etc/systemd/network/*",
		} {
			matches, err := globber.GlobRegular(pattern)
			if err != nil {
				continue
			}

			paths = append(paths, matches...)
		}
	}

	sort.Strings(paths)

	return slices.Compact(paths)
}
