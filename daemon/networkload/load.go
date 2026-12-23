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
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"log/slog"
	"os"

	"goodkind.io/mwan/daemon/internal/config"
	"goodkind.io/mwan/daemon/networkjson"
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

	if err := schema.ValidateConfigJSON(standard); err != nil {
		return nil, &SchemaError{err: err}
	}

	loaded, err := networkjson.DecodeStandard(standard)
	if err != nil {
		return nil, &SemanticError{err: err}
	}

	return loaded, nil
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
	data, err := os.ReadFile(path)
	if err != nil {
		slog.Error("networkjson: read failed", "err", err, "path", path)

		return nil, "", fmt.Errorf("read %s: %w", path, err)
	}

	sum := sha256.Sum256(data)
	hash := hex.EncodeToString(sum[:])

	schema, err := yangschema.LoadSchema(schemaDir)
	if err != nil {
		slog.Error("networkjson: schema load failed", "err", err, "schema_dir", schemaDir)

		return nil, "", fmt.Errorf("load schema from %s: %w", schemaDir, err)
	}
	defer schema.Close()

	loaded, err := ValidateAndDecode(data, schema)
	if err != nil {
		return nil, "", loadFailed(path, err)
	}

	return loaded, hash, nil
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
