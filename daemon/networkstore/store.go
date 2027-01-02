// Package networkstore defines the storage port
// that loads, watches, and optionally saves raw
// network configuration documents.
//
// Backends implement Backend and optionally
// Writer so daemon validation, apply, and
// rollback stay independent of storage.
//
// Example:
//
//	backend: "file" -> Document{Revision: 0}
package networkstore

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
)

var (
	// ErrReadOnly reports a Save call on a backend
	// that does not implement Writer.
	ErrReadOnly = errors.New("networkstore: backend is read-only")

	// ErrNotFound reports a Load call when the
	// configured backend has no stored document.
	ErrNotFound = errors.New("networkstore: configuration not found")
)

// Document holds raw network configuration bytes
// read from or written to a storage backend.
type Document struct {
	Data     []byte
	Hash     string
	Revision int64
}

// ChangeEvent reports that the stored network
// configuration changed in a backend.
type ChangeEvent struct {
	Revision int64
	Hash     string
}

// Backend defines the contract every network
// configuration storage backend implements.
type Backend interface {
	Name() string
	Source() string
	Load(ctx context.Context) (Document, error)
	Watch(ctx context.Context) (<-chan ChangeEvent, error)
}

// Writer is an optional capability for backends
// that persist updated network documents.
type Writer interface {
	Save(ctx context.Context, data []byte) (Document, error)
}

// SHA256Hex returns the lowercase 64-character
// SHA-256 hex digest of data.
//
// Every storage backend calls SHA256Hex so
// hashes match across file and database stores.
//
// Example:
//
//	e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855
func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)

	return hex.EncodeToString(sum[:])
}
