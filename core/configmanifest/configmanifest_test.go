package configmanifest

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"slices"
	"strings"
	"testing"
)

type memoryReader struct {
	files map[string][]byte
	globs map[string][]string
}

func (m memoryReader) ReadFile(path string) ([]byte, error) {
	data, ok := m.files[path]
	if !ok {
		return nil, errors.New("not found")
	}

	return data, nil
}

func (m memoryReader) GlobRegular(pattern string) ([]string, error) {
	return m.globs[pattern], nil
}

func TestCriticalPathsDefaultsAndCustomPaths(t *testing.T) {
	t.Parallel()

	defaults := criticalPaths("", "", nil)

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
	custom := criticalPaths(customConfig, customNetwork, nil)
	if !slices.Contains(custom, customConfig) || !slices.Contains(custom, customNetwork) {
		t.Errorf("custom criticalPaths missing custom files: %v", custom)
	}

	if slices.Contains(custom, defaultConfigPath) || slices.Contains(custom, defaultNetworkPath) {
		t.Errorf("custom criticalPaths retained default paths: %v", custom)
	}
}

func TestReadHashesActivePathsAndDetectsEdits(t *testing.T) {
	t.Parallel()

	configPath := "/etc/mwan/test-config.toml"
	networkPath := "/etc/mwan/test-network.json"
	linkPath := "/etc/systemd/network/10-mwan-test.link"
	configData := []byte("[daemon]\nrole = \"wan\"\n")
	networkData := []byte("{}\n")
	linkData := []byte("[Match]\nPermanentMACAddress=02:00:5e:00:53:77\n")

	reader := memoryReader{
		files: map[string][]byte{
			configPath:  configData,
			networkPath: networkData,
			linkPath:    linkData,
		},
		globs: map[string][]string{
			"/etc/systemd/network/*": {linkPath},
		},
	}

	state := Read(configPath, networkPath, reader)
	configSum := sha256.Sum256(configData)
	networkSum := sha256.Sum256(networkData)
	linkSum := sha256.Sum256(linkData)
	wantConfigLine := hex.EncodeToString(configSum[:]) + "  " + configPath + "\n"
	wantNetworkLine := hex.EncodeToString(networkSum[:]) + "  " + networkPath + "\n"
	wantLinkLine := hex.EncodeToString(linkSum[:]) + "  " + linkPath + "\n"

	if !strings.Contains(state.ConfigManifest, wantConfigLine) {
		t.Fatalf("manifest missing config entry %q: %q", wantConfigLine, state.ConfigManifest)
	}

	if !strings.Contains(state.ConfigManifest, wantNetworkLine) {
		t.Fatalf("manifest missing network entry %q: %q", wantNetworkLine, state.ConfigManifest)
	}

	if !strings.Contains(state.ConfigManifest, wantLinkLine) {
		t.Fatalf("manifest missing link entry %q: %q", wantLinkLine, state.ConfigManifest)
	}

	duplicate := Read(networkPath, networkPath, reader)
	if strings.Count(duplicate.ConfigManifest, networkPath) != 1 {
		t.Fatalf("manifest duplicated identical path: %q", duplicate.ConfigManifest)
	}

	updatedData := []byte("{\"changed\":true}\n")
	reader.files[networkPath] = updatedData

	updated := Read(configPath, networkPath, reader)
	if updated.ConfigHash == state.ConfigHash || updated.ConfigManifest == state.ConfigManifest {
		t.Fatalf(
			"network edit did not change hash and manifest: before=%+v after=%+v",
			state,
			updated,
		)
	}
}
