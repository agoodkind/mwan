package networkload_test

// Loader JSONC tests check that commented kernel and OVS documents produce
// identical canonical JSON and decoded configuration to uncommented files,
// preserve line numbers on schema failures, and reload cleanly.
//
// Example:
//
//	commented ovs-openflow.json -> validated OVS bridge br-mwan configuration

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"strconv"
	"strings"
	"testing"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
)

func TestLoadAndStoreReloadAcceptJSONCComments(t *testing.T) {
	schemaDir := writeSchemaDir(t)
	plain := readFile(t, networkMinPath)
	commentedLink := managementLink + " /* management port */"
	commented := "// Top-of-file comment for kernel gateway\n" +
		"/* Multi-line block comment\n" +
		"   explaining routing slots */\n" +
		strings.Replace(string(plain), managementLink, commentedLink, 1) +
		"\n// EOF comment without trailing newline"

	plainPath := writeDocument(t, plain)
	commentedPath := filepath.Join(t.TempDir(), "network.jsonc")
	if err := os.WriteFile(commentedPath, []byte(commented), 0o600); err != nil {
		t.Fatalf("write %s: %v", commentedPath, err)
	}

	want, err := networkload.Load(plainPath, schemaDir)
	if err != nil {
		t.Fatalf("Load plain: %v", err)
	}

	got, err := networkload.Load(commentedPath, schemaDir)
	if err != nil {
		t.Fatalf("Load commented: %v", err)
	}

	requireSameConfig(t, want, got)

	wantURLs := []string{"https://example.test/ip"}
	if gotURLs := got.Health["webpass"].HTTPURLs; !reflect.DeepEqual(gotURLs, wantURLs) {
		t.Fatalf("HTTPURLs = %v, want %v", gotURLs, wantURLs)
	}

	wantCanonical, err := networkjson.Canonicalize(plain)
	if err != nil {
		t.Fatalf("Canonicalize plain: %v", err)
	}

	gotCanonical, err := networkjson.Canonicalize([]byte(commented))
	if err != nil {
		t.Fatalf("Canonicalize commented: %v", err)
	}

	if string(gotCanonical) != string(wantCanonical) {
		t.Fatalf("Canonicalize differs:\ngot  %s\nwant %s", gotCanonical, wantCanonical)
	}

	store, err := networkload.NewStore(commentedPath, schemaDir)
	if err != nil {
		t.Fatalf("NewStore: %v", err)
	}

	requireSameConfig(t, want, store.Current())

	// Editing only comments keeps decoded configuration unchanged on reload.
	editedComments := "// Updated header comment\n" + string(plain) + "\n/* trailing */"
	if err := os.WriteFile(commentedPath, []byte(editedComments), 0o600); err != nil {
		t.Fatalf("rewrite %s: %v", commentedPath, err)
	}

	changed, err := store.Reload()
	if err != nil {
		t.Fatalf("Store.Reload comment-only change: %v", err)
	}

	if changed {
		t.Fatal("Store.Reload reported a config change after editing only comments")
	}

	// Updating a real field alongside comments triggers a reload.
	const (
		oldTimeout = `"probe-timeout": 2000`
		newTimeout = `"probe-timeout": 2500 /* ms */`
	)

	updatedBody := "// Updated timeout\n" +
		strings.Replace(string(plain), oldTimeout, newTimeout, 1)
	if err := os.WriteFile(commentedPath, []byte(updatedBody), 0o600); err != nil {
		t.Fatalf("rewrite %s: %v", commentedPath, err)
	}

	changed, err = store.Reload()
	if err != nil {
		t.Fatalf("Store.Reload updated config: %v", err)
	}

	if !changed {
		t.Fatal("Store.Reload missed a probe-timeout update in a commented document")
	}

	const updatedTimeoutMillis = 2500

	if gotTimeout := store.Current().ProbeTimeoutMillis; gotTimeout != updatedTimeoutMillis {
		t.Fatalf("ProbeTimeoutMillis = %d, want %d", gotTimeout, updatedTimeoutMillis)
	}
}

func TestLoadOVSAcceptsJSONCCommentsOnPortsAndRules(t *testing.T) {
	schemaDir := writeSchemaDir(t)
	plain := readFile(t, "testdata/ovs-openflow.json")
	const (
		oldBridge   = `"bridge": "br-mwan-of",`
		newBridge   = `"bridge": "br-mwan-of", // bridge created by mwan`
		oldPriority = `"priority": 100,`
		newPriority = `"priority": 100, /* rule lookup priority */`
	)

	commented := "// OVS bridge configuration with inline comments\n" + string(plain)
	commented = strings.Replace(commented, oldBridge, newBridge, 1)
	commented = strings.Replace(commented, oldPriority, newPriority, 1)
	commented += "\n// final comment without newline"

	want, err := networkload.LoadOVS(writeDocument(t, plain), schemaDir)
	if err != nil {
		t.Fatalf("LoadOVS plain: %v", err)
	}

	got, err := networkload.LoadOVS(writeDocument(t, []byte(commented)), schemaDir)
	if err != nil {
		t.Fatalf("LoadOVS commented: %v", err)
	}

	if !reflect.DeepEqual(got, want) {
		t.Fatalf("LoadOVS commented differs:\ngot  %+v\nwant %+v", got, want)
	}
}

func TestValidateAndDecodePreservesSchemaLineAndClassifiesJSONCErrors(t *testing.T) {
	schema := loadEmbedded(t)
	base := readFile(t, networkMinPath)

	t.Run(
		"schema error preserves line number after multiline comments",
		func(t *testing.T) {
			header := "// line 1 comment\n/* line 2 comment\n   line 3 comment */\n"
			blankHeader := strings.Repeat(" ", len("// line 1 comment")) + "\n" +
				strings.Repeat(" ", len("/* line 2 comment")) + "\n" +
				strings.Repeat(" ", len("   line 3 comment */")) + "\n"
			badBody := replaceOnce(t, base, managementLink, unknownMember)
			document := append([]byte(header), badBody...)
			blankDocument := append([]byte(blankHeader), badBody...)

			_, err := networkload.ValidateAndDecode(document, schema)
			var rejected *networkload.SchemaError
			if !errors.As(err, &rejected) {
				t.Fatalf("error = %v, want *networkload.SchemaError", err)
			}

			_, blankErr := networkload.ValidateAndDecode(blankDocument, schema)
			if blankErr == nil {
				t.Fatal("expected blank-padded invalid document to fail schema validation")
			}

			if err.Error() != blankErr.Error() {
				t.Fatalf("SchemaError differs:\ngot  %q\nwant %q", err.Error(), blankErr.Error())
			}

			unknownPos := strings.Index(string(document), "unknown-member")
			wantLine := strings.Count(string(document[:unknownPos]), "\n") + 1
			if strings.Contains(err.Error(), "line ") &&
				!strings.Contains(err.Error(), strconv.Itoa(wantLine)) {
				t.Fatalf("SchemaError = %q, want line %d", err.Error(), wantLine)
			}
		},
	)

	t.Run(
		"unclosed block comment returns JSONError",
		func(t *testing.T) {
			document := append([]byte("/* unclosed header\n"), base...)
			_, err := networkload.ValidateAndDecode(document, schema)
			var malformed *networkload.JSONError
			if !errors.As(err, &malformed) {
				t.Fatalf("error = %v, want *networkload.JSONError", err)
			}

			if !strings.Contains(err.Error(), "unclosed block comment") {
				t.Fatalf("error = %q, want unclosed block comment", err.Error())
			}
		},
	)

	t.Run(
		"trailing comma with comments returns JSONError",
		func(t *testing.T) {
			const trailingLink = `{ "name": "enmgmt0", "type": "iana-if-type:other", /* trailing */ }`

			document := replaceOnce(t, base, managementLink, trailingLink)
			_, err := networkload.ValidateAndDecode(document, schema)
			var malformed *networkload.JSONError
			if !errors.As(err, &malformed) {
				t.Fatalf("error = %v, want *networkload.JSONError", err)
			}
		},
	)
}
