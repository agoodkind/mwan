package configstate

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

func TestCriticalPathsDefaultsAndCustomPaths(t *testing.T) {
	t.Parallel()

	defaults := criticalPaths("", "")

	for _, want := range []string{
		defaultConfigPath,
		defaultNetworkPath,
		"/etc/mwan/mwan.env",
		"/etc/iproute2/rt_tables",
		"/etc/sysctl.d/99-mwan.conf",
		"/etc/wpa_supplicant/wpa_supplicant.conf",
	} {
		if !slices.Contains(defaults, want) {
			t.Errorf("default criticalPaths missing %q: %v", want, defaults)
		}
	}

	customConfig := "/custom/gateway.toml"
	customNetwork := "/custom/topology.json"
	custom := criticalPaths(customConfig, customNetwork)
	if !slices.Contains(custom, customConfig) || !slices.Contains(custom, customNetwork) {
		t.Errorf("custom criticalPaths missing custom files: %v", custom)
	}

	if slices.Contains(custom, defaultConfigPath) || slices.Contains(custom, defaultNetworkPath) {
		t.Errorf("custom criticalPaths retained default paths: %v", custom)
	}
}

func TestReadHashesActivePathsAndDetectsEdits(t *testing.T) {
	t.Parallel()

	dir := t.TempDir()
	configPath := filepath.Join(dir, "config.toml")
	networkPath := filepath.Join(dir, "network.json")
	configData := []byte("[daemon]\nrole = \"wan\"\n")
	networkData := []byte("{}\n")

	if err := os.WriteFile(configPath, configData, 0o600); err != nil {
		t.Fatal(err)
	}

	if err := os.WriteFile(networkPath, networkData, 0o600); err != nil {
		t.Fatal(err)
	}

	state := Read(configPath, networkPath)
	configSum := sha256.Sum256(configData)
	networkSum := sha256.Sum256(networkData)
	wantConfigLine := hex.EncodeToString(configSum[:]) + "  " + configPath + "\n"
	wantNetworkLine := hex.EncodeToString(networkSum[:]) + "  " + networkPath + "\n"

	if !strings.Contains(state.ConfigManifest, wantConfigLine) {
		t.Fatalf("manifest missing config entry %q: %q", wantConfigLine, state.ConfigManifest)
	}

	if !strings.Contains(state.ConfigManifest, wantNetworkLine) {
		t.Fatalf("manifest missing network entry %q: %q", wantNetworkLine, state.ConfigManifest)
	}

	if strings.Count(state.ConfigManifest, configPath) != 1 {
		t.Fatalf("manifest duplicated config entry: %q", state.ConfigManifest)
	}

	duplicate := Read(networkPath, networkPath)
	if strings.Count(duplicate.ConfigManifest, networkPath) != 1 {
		t.Fatalf("manifest duplicated identical path: %q", duplicate.ConfigManifest)
	}

	updatedData := []byte("{\"changed\":true}\n")
	if err := os.WriteFile(networkPath, updatedData, 0o600); err != nil {
		t.Fatal(err)
	}

	updated := Read(configPath, networkPath)
	if updated.ConfigHash == state.ConfigHash || updated.ConfigManifest == state.ConfigManifest {
		t.Fatalf(
			"network edit did not change hash and manifest: before=%+v after=%+v",
			state,
			updated,
		)
	}

	updatedSum := sha256.Sum256(updatedData)
	wantUpdatedLine := hex.EncodeToString(updatedSum[:]) + "  " + networkPath + "\n"
	if !strings.Contains(updated.ConfigManifest, wantUpdatedLine) {
		t.Fatalf("updated manifest missing %q: %q", wantUpdatedLine, updated.ConfigManifest)
	}
}
