// Package networkload validates network documents with libyang before
// semantic decoding.
//
// Both dataplanes use this loader to validate WANCONFIG before starting.
//
// Example:
//
//	network.json with // uplink comments -> YANG validation -> semantic config
package networkload

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkstore"
	"goodkind.io/mwan/daemon/networkstore/filestore"
	"goodkind.io/mwan/daemon/yangschema"
)

// JSONError wraps errors from [networkjson.Canonicalize] for [errors.As].
type JSONError struct {
	err error
}

// Error prefixes JSON canonicalization error text with "decode: ".
//
// Callers print Error output when displaying malformed network documents.
// The prefix identifies the canonicalization stage before schema validation.
//
// Example:
//
//	A file with a trailing comma fails canonicalization and formats as
//	"decode: invalid character '}' looking for beginning of object key".
func (e *JSONError) Error() string {
	return "decode: " + e.err.Error()
}

// Unwrap returns the underlying JSON canonicalization error.
//
// Load inspects Unwrap to format decode errors together with the source
// document path.
//
// Example:
//
//	Errors.As matches *JSONError and unwraps the json.SyntaxError so
//	the loader logs the exact byte offset in /etc/mwan/network.json.
func (e *JSONError) Unwrap() error {
	return e.err
}

// SchemaError wraps schema validation errors for [errors.As] matching.
// SchemaError wraps [yangschema.ErrSchemaClosed] for nil or closed schemas.
type SchemaError struct {
	err error
}

// Error prefixes schema validation error text with "validate: ".
//
// Callers display Error output when libyang rejects a network document.
// The prefix separates YANG constraint failures from JSON syntax errors.
//
// Example:
//
//	A missing required leaf in network.json formats as
//	"validate: yangschema: validation failed: missing mandatory node".
func (e *SchemaError) Error() string {
	return "validate: " + e.err.Error()
}

// Unwrap returns the underlying schema validation error.
//
// Load calls Unwrap when reporting schema rejections alongside the file
// path that failed validation.
//
// Example:
//
//	Errors.As matches *SchemaError and unwraps the libyang error string
//	for inclusion in the startup error log.
func (e *SchemaError) Unwrap() error {
	return e.err
}

// SemanticError wraps [networkjson.Decode] errors for [errors.As] matching.
type SemanticError struct {
	err error
}

// Error returns the semantic decoding error text without a prefix.
//
// Callers display Error output when semantic checks reject a document that
// passed JSON and YANG validation.
//
// Example:
//
//	Two providers using table 100 fail decoding and format as
//	"wan backup: table-id 100 is already taken by wan primary".
func (e *SemanticError) Error() string {
	return e.err.Error()
}

// Unwrap returns the underlying semantic decoding error.
//
// Load calls Unwrap to distinguish syntax errors from semantic rejections
// during error logging.
//
// Example:
//
//	Errors.As matches *SemanticError and unwraps the duplicate table-id
//	error returned by networkjson.Decode.
func (e *SemanticError) Unwrap() error {
	return e.err
}

// ValidateAndDecode strips JSONC comments once, runs canonicalization, YANG
// validation, and semantic decoding on raw JSON bytes.
//
// Each stage reads the standardized byte slice and returns JSONError,
// SchemaError, or SemanticError on failure. Callers pass an open libyang
// schema handle.
//
// Example:
//
//	The reload handler calls ValidateAndDecode on the contents of
//	/etc/mwan/network.json before swapping the active gateway config.
func ValidateAndDecode(data []byte, schema *yangschema.Schema) (*networkjson.Config, error) {
	standard, err := networkjson.StripComments(data)
	if err != nil {
		slog.Error("networkjson: canonicalize rejected document", "err", err)

		return nil, &JSONError{err: fmt.Errorf("canonicalize: %w", err)}
	}

	return ValidateAndDecodeStandard(standard, schema)
}

// ValidateAndDecodeStandard validates and decodes pre-stripped RFC 8259 JSON
// bytes.
//
// Multi-stage callers pass pre-stripped RFC 8259 bytes for canonical checks,
// libyang schema validation, and semantic decoding in one pass.
//
//	Input JSON:
//	{
//	  "ietf-interfaces:interfaces": {"unknown": true}
//	}
//	Expected error: schema validation error on line 2
func ValidateAndDecodeStandard(
	standard []byte,
	schema *yangschema.Schema,
) (*networkjson.Config, error) {
	if _, err := networkjson.CanonicalizeStandard(standard); err != nil {
		return nil, &JSONError{err: err}
	}

	validated, err := schema.ValidateAndPrintConfigJSON(standard)
	if err != nil {
		return nil, &SchemaError{err: err}
	}

	validated = restoreExplicitEmptyHealthTargets(standard, validated)

	loaded, err := networkjson.DecodeStandard(validated)
	if err != nil {
		return nil, &SemanticError{err: err}
	}

	return loaded, nil
}

type rawHealthTargetsDoc struct {
	Interfaces struct {
		Interface []struct {
			Name string `json:"name"`
			WAN  *struct {
				Health *struct {
					TargetsV4 []string `json:"targets-v4"`
					TargetsV6 []string `json:"targets-v6"`
				} `json:"health"`
			} `json:"goodkind-mwan-steering:wan"`
		} `json:"interface"`
	} `json:"ietf-interfaces:interfaces"`
}

type emptyHealthTargets struct {
	v4 bool
	v6 bool
}

// YANG leaf-lists do not distinguish an explicit empty JSON array from an
// absent leaf-list, so libyang omits empty targets-v4 and targets-v6 arrays
// when printing the validated tree. Re-inserting explicit empty arrays before
// semantic decode preserves the distinction between disabling probes for a
// family ([]string{}) and inheriting default resolvers (nil).
func restoreExplicitEmptyHealthTargets(standard []byte, validated []byte) []byte {
	missing := collectEmptyHealthTargets(standard)
	if len(missing) == 0 {
		return validated
	}

	var doc map[string]json.RawMessage
	if err := json.Unmarshal(validated, &doc); err != nil {
		return validated
	}

	rawIfacesContainer, hasIfaces := doc["ietf-interfaces:interfaces"]
	if !hasIfaces {
		return validated
	}

	var ifacesContainer map[string]json.RawMessage
	if err := json.Unmarshal(rawIfacesContainer, &ifacesContainer); err != nil {
		return validated
	}

	rawIfaces, hasList := ifacesContainer["interface"]
	if !hasList {
		return validated
	}

	var ifaces []json.RawMessage
	if err := json.Unmarshal(rawIfaces, &ifaces); err != nil {
		return validated
	}

	if !applyEmptyHealthTargets(ifaces, missing) {
		return validated
	}

	encodedIfaces, err := json.Marshal(ifaces)
	if err != nil {
		return validated
	}

	ifacesContainer["interface"] = encodedIfaces

	encodedContainer, err := json.Marshal(ifacesContainer)
	if err != nil {
		return validated
	}

	doc["ietf-interfaces:interfaces"] = encodedContainer

	patched, err := json.Marshal(doc)
	if err != nil {
		return validated
	}

	return patched
}

func collectEmptyHealthTargets(standard []byte) map[string]emptyHealthTargets {
	var raw rawHealthTargetsDoc
	if err := json.Unmarshal(standard, &raw); err != nil {
		return nil
	}

	missing := make(map[string]emptyHealthTargets)

	for _, entry := range raw.Interfaces.Interface {
		if entry.WAN == nil || entry.WAN.Health == nil {
			continue
		}

		v4Empty := entry.WAN.Health.TargetsV4 != nil && len(entry.WAN.Health.TargetsV4) == 0
		v6Empty := entry.WAN.Health.TargetsV6 != nil && len(entry.WAN.Health.TargetsV6) == 0
		if v4Empty || v6Empty {
			missing[entry.Name] = emptyHealthTargets{v4: v4Empty, v6: v6Empty}
		}
	}

	return missing
}

func applyEmptyHealthTargets(
	ifaces []json.RawMessage,
	missing map[string]emptyHealthTargets,
) bool {
	changed := false

	for idx, rawItem := range ifaces {
		updated, itemChanged := patchInterfaceEmptyHealthTargets(rawItem, missing)
		if itemChanged {
			ifaces[idx] = updated
			changed = true
		}
	}

	return changed
}

func patchInterfaceEmptyHealthTargets(
	rawItem json.RawMessage,
	missing map[string]emptyHealthTargets,
) (json.RawMessage, bool) {
	var ifaceMap map[string]json.RawMessage
	if err := json.Unmarshal(rawItem, &ifaceMap); err != nil {
		return rawItem, false
	}

	var name string
	if err := json.Unmarshal(ifaceMap["name"], &name); err != nil {
		return rawItem, false
	}

	flags, needsPatch := missing[name]
	if !needsPatch {
		return rawItem, false
	}

	rawWAN, hasWAN := ifaceMap["goodkind-mwan-steering:wan"]
	if !hasWAN {
		return rawItem, false
	}

	var wanMap map[string]json.RawMessage
	if err := json.Unmarshal(rawWAN, &wanMap); err != nil {
		return rawItem, false
	}

	rawHealth, hasHealth := wanMap["health"]
	if !hasHealth {
		return rawItem, false
	}

	encodedHealth, patched := patchHealthTargetsMap(rawHealth, flags)
	if !patched {
		return rawItem, false
	}

	wanMap["health"] = encodedHealth

	encodedWAN, err := json.Marshal(wanMap)
	if err != nil {
		return rawItem, false
	}

	ifaceMap["goodkind-mwan-steering:wan"] = encodedWAN

	encodedIface, err := json.Marshal(ifaceMap)
	if err != nil {
		return rawItem, false
	}

	return encodedIface, true
}

func patchHealthTargetsMap(
	rawHealth json.RawMessage,
	flags emptyHealthTargets,
) (json.RawMessage, bool) {
	var healthMap map[string]json.RawMessage
	if err := json.Unmarshal(rawHealth, &healthMap); err != nil {
		return rawHealth, false
	}

	emptyList := json.RawMessage("[]")
	patched := false

	if flags.v4 {
		if _, exists := healthMap["targets-v4"]; !exists {
			healthMap["targets-v4"] = emptyList
			patched = true
		}
	}

	if flags.v6 {
		if _, exists := healthMap["targets-v6"]; !exists {
			healthMap["targets-v6"] = emptyList
			patched = true
		}
	}

	if !patched {
		return rawHealth, false
	}

	encodedHealth, err := json.Marshal(healthMap)
	if err != nil {
		return rawHealth, false
	}

	return encodedHealth, true
}

var errNilBackend = errors.New("networkload: storage backend is required")

func validateAndDecodeFromSource(
	source string,
	data []byte,
	schemaDir string,
) (*networkjson.Config, error) {
	schema, err := yangschema.LoadSchema(schemaDir)
	if err != nil {
		slog.Error("networkjson: schema load failed", "err", err, "schema_dir", schemaDir)

		return nil, fmt.Errorf("load schema from %s: %w", schemaDir, err)
	}
	defer schema.Close()

	loaded, err := ValidateAndDecode(data, schema)
	if err != nil {
		return nil, loadFailed(source, err)
	}

	return loaded, nil
}

// LoadWithHashFromBackend reads raw document bytes
// from backend, validates them against schemaDir,
// and decodes the network configuration tree.
//
// Every storage backend shares this single YANG
// validation and semantic decode pipeline.
//
// Example:
//
//	backend "sqlite" -> validated Config + SHA-256 hex digest
func LoadWithHashFromBackend(
	ctx context.Context,
	backend networkstore.Backend,
	schemaDir string,
) (*networkjson.Config, string, error) {
	if backend == nil {
		return nil, "", errNilBackend
	}

	doc, err := backend.Load(ctx)
	if err != nil {
		slog.Error(
			"networkjson: read failed",
			"err",
			err,
			"backend",
			backend.Name(),
			"source",
			backend.Source(),
		)

		return nil, "", fmt.Errorf("read %s: %w", backend.Source(), err)
	}

	hash := doc.Hash
	if hash == "" {
		hash = networkstore.SHA256Hex(doc.Data)
	}

	loaded, err := validateAndDecodeFromSource(backend.Source(), doc.Data, schemaDir)
	if err != nil {
		return nil, "", err
	}

	return loaded, hash, nil
}

// LoadFromBackend reads a network document from
// backend, validates it against schemaDir, and
// decodes the network configuration tree.
//
// Example:
//
//	backend "sqlite" -> validated *networkjson.Config
func LoadFromBackend(
	ctx context.Context,
	backend networkstore.Backend,
	schemaDir string,
) (*networkjson.Config, error) {
	loaded, _, err := LoadWithHashFromBackend(ctx, backend, schemaDir)

	return loaded, err
}

// LoadWithHash reads path, computes the SHA-256 hex digest of its raw bytes,
// validates it against schemaDir, and decodes the network configuration tree.
//
// Computing the digest from the exact bytes read avoids races with later edits
// on disk and lets callers report the hash of the document loaded in memory.
//
// Example:
//
//	A SIGHUP reload reads /etc/mwan/network.json once and receives both the
//	decoded config and its 64-character SHA-256 hex digest.
func LoadWithHash(path string, schemaDir string) (*networkjson.Config, string, error) {
	backend, err := filestore.New(path)
	if err != nil {
		slog.Error("networkjson: invalid file store path", "path", path, "err", err)

		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}

	return LoadWithHashFromBackend(context.Background(), backend, schemaDir)
}

// LoadContext reads path using ctx, validates it
// against schemaDir, and decodes the network
// configuration tree.
//
// Example:
//
//	/etc/mwan/network.json -> validated *networkjson.Config
func LoadContext(
	ctx context.Context,
	path string,
	schemaDir string,
) (*networkjson.Config, error) {
	backend, err := filestore.New(path)
	if err != nil {
		slog.ErrorContext(ctx, "networkjson: invalid file store path", "path", path, "err", err)

		return nil, fmt.Errorf("read %s: %w", path, err)
	}

	return LoadFromBackend(ctx, backend, schemaDir)
}

// Load reads path, validates it against schemaDir, and decodes the network
// configuration tree.
//
// Unreadable files, schema rejections, missing group-wide values, and
// conflicts between providers fail fatally. A defect inside one provider
// entry rejects that entry in Config.Rejected while keeping the remaining
// providers active. A document with zero loadable providers fails fatally.
//
// Example:
//
//	Daemon startup calls Load with /etc/mwan/network.json and
//	/usr/local/share/wanconfig/yang to compile WAN and firewall intent.
func Load(path string, schemaDir string) (*networkjson.Config, error) {
	loaded, _, err := LoadWithHash(path, schemaDir)

	return loaded, err
}

func loadFailed(path string, err error) error {
	if rejected, ok := errors.AsType[*SchemaError](err); ok {
		slog.Error("networkjson: schema validation failed", "err", rejected.Unwrap(), "path", path)

		return fmt.Errorf("validate %s: %w", path, rejected.Unwrap())
	}

	if malformed, ok := errors.AsType[*JSONError](err); ok {
		slog.Error("networkjson: decode failed", "err", malformed.Unwrap(), "path", path)

		return fmt.Errorf("decode %s: %w", path, malformed.Unwrap())
	}

	if syntax, ok := errors.AsType[*networkjson.SyntaxError](err); ok {
		slog.Error("networkjson: decode failed", "err", syntax.Unwrap(), "path", path)

		return fmt.Errorf("decode %s: %w", path, syntax.Unwrap())
	}

	// build returns a missing group-wide value, a provider-set conflict (a
	// duplicate routing number, a reserved table), and a document with no
	// loadable provider. The wrapped error text states which.
	slog.Error("networkjson: configuration rejected", "err", err, "path", path)

	return fmt.Errorf("%s: %w", path, err)
}

// ApplyFrom loads and validates path and updates cfg only on success.
//
// Daemon startup and reload callers invoke ApplyFrom with the configured
// network document path and YANG schema directory. It leaves cfg unchanged
// if reading, schema validation, or semantic decoding fails.
//
// Example:
//
//	When /etc/mwan/network.json fails YANG validation during SIGHUP
//	reload, the daemon keeps forwarding with its prior configuration.
func ApplyFrom(cfg *config.Config, path string, schemaDir string) error {
	loaded, err := Load(path, schemaDir)
	if err != nil {
		return err
	}

	loaded.Apply(cfg)

	return nil
}
