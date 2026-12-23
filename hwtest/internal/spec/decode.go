// Package spec loads and validates lab files and test plans before the
// hardware test controller opens any SSH connection.
//
// Example:
//
//	A lab file stored in mwan-bf2-poc lists the peer host, the card host,
//	their physical ports, and expected baseline entries. LoadLab rejects
//	any unknown JSON field or missing required field.
package spec

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"os"
	"strings"
)

var (
	errEmptyInput   = errors.New("input is empty")
	errTrailingData = errors.New("unexpected trailing JSON data")
)

func loadAndHash(
	path string,
	kind string,
	decode func(*json.Decoder) error,
	validate func() error,
) (string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		slog.Error("failed to read spec file", "kind", kind, "path", path, "err", err)

		return "", fmt.Errorf("read %s file %s: %w", kind, path, err)
	}

	if err := decodeStrict(bytes.NewReader(raw), decode); err != nil {
		slog.Error("failed to parse spec file", "kind", kind, "path", path, "err", err)

		return "", fmt.Errorf("parse %s file %s: %w", kind, path, err)
	}

	if err := validate(); err != nil {
		slog.Error("spec validation failed", "kind", kind, "path", path, "err", err)

		return "", fmt.Errorf("validate %s file %s: %w", kind, path, err)
	}

	sum := sha256.Sum256(raw)

	return hex.EncodeToString(sum[:]), nil
}

func decodeStrict(reader io.Reader, decode func(*json.Decoder) error) error {
	raw, err := io.ReadAll(reader)
	if err != nil {
		slog.Error("failed to read spec input", "err", err)

		return fmt.Errorf("read spec: %w", err)
	}

	if len(strings.TrimSpace(string(raw))) == 0 {
		return errEmptyInput
	}

	decoder := json.NewDecoder(strings.NewReader(string(raw)))
	decoder.DisallowUnknownFields()

	if err := decode(decoder); err != nil {
		slog.Error("failed to decode spec JSON", "err", err)

		return fmt.Errorf("decode spec: %w", err)
	}

	var trailing json.RawMessage
	if err := decoder.Decode(&trailing); !errors.Is(err, io.EOF) {
		return errTrailingData
	}

	return nil
}
