package commandline

// These tests verify that early-boot link setup writes udev .link files and
// systemd-networkd .network files into a target unit directory and reports a
// missing WANCONFIG document.
//
// Example:
//
//	mwan link-setup --network /etc/mwan/network.json

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"goodkind.io/mwan/gateway/internal/commandline/commandopts"
)

func TestRunLinkSetupDirWritesLinkAndNetworkFiles(t *testing.T) {
	t.Parallel()
	body, err := os.ReadFile("../../yang/instances/network-freeform.json")
	if err != nil {
		t.Fatal(err)
	}

	driverMatch := `"match": { "driver": "igc" }`
	macMatch := `"match": { "hardware-address": "02:00:5e:52:10:01" }`
	document := strings.Replace(string(body), driverMatch, macMatch, 1)
	if document == string(body) {
		t.Fatal("fixture lacks driver match")
	}

	internal := `{ "name": "enmwanbr0", "type": "iana-if-type:other" }`
	owned := `{"name":"ownedboot0","type":"iana-if-type:other","goodkind-mwan-steering:connection-id":"ownedboot0","goodkind-mwan-steering:owner":"mwan","goodkind-mwan-steering:link":{"match":{"hardware-address":"02:00:5e:52:20:01"}}},`
	updated := strings.Replace(document, internal, owned+internal, 1)
	if updated == document {
		t.Fatal("fixture lacks internal interface")
	}

	document = updated

	networkPath := filepath.Join(t.TempDir(), "network.json")
	if err := os.WriteFile(networkPath, []byte(document), 0o600); err != nil {
		t.Fatal(err)
	}

	unitDir := t.TempDir()
	options := commandopts.LinkSetup{
		NetworkPath: networkPath,
		SchemaDir:   networkSchemaDirForTest(t),
	}
	if err := runLinkSetupDir(t.Context(), options, unitDir); err != nil {
		t.Fatalf("runLinkSetupDir: %v", err)
	}

	networkFile := filepath.Join(unitDir, "20-enwebpass0.network")
	if _, err := os.Stat(networkFile); err != nil {
		t.Fatalf("rendered networkd file %s absent: %v", networkFile, err)
	}

	entries, err := os.ReadDir(unitDir)
	if err != nil {
		t.Fatalf("read unit directory: %v", err)
	}

	ownedLinks := 0

	for _, entry := range entries {
		if !strings.HasPrefix(entry.Name(), "10-mwan-") ||
			!strings.HasSuffix(entry.Name(), ".link") {
			continue
		}

		content, readErr := os.ReadFile(filepath.Join(unitDir, entry.Name()))
		if readErr != nil {
			t.Fatalf("read %s: %v", entry.Name(), readErr)
		}

		if strings.Contains(string(content), "Name=ownedboot0\n") {
			ownedLinks++
		}
	}

	if ownedLinks != 1 {
		t.Fatalf("owned 10-mwan-*.link files = %d, want 1", ownedLinks)
	}
}

func TestRunLinkSetupDirReturnsErrorForMissingNetworkFile(t *testing.T) {
	t.Parallel()
	options := commandopts.LinkSetup{
		NetworkPath: filepath.Join(t.TempDir(), "missing.json"),
		SchemaDir:   networkSchemaDirForTest(t),
	}
	if err := runLinkSetupDir(t.Context(), options, t.TempDir()); err == nil {
		t.Fatal("runLinkSetupDir with missing network file returned nil, want error")
	}
}
