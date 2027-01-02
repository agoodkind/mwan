package provider

import (
	"context"

	"goodkind.io/mwan/daemon/networkjson"
)

// DocumentErrorKind classifies failures returned
// by a DocumentValidator implementation.
type DocumentErrorKind int

const (
	// DocumentErrorInvalidConfig marks semantic
	// configuration errors after schema checks.
	DocumentErrorInvalidConfig DocumentErrorKind = iota
	// DocumentErrorSchemaUnavailable marks errors
	// loading the embedded YANG schema.
	DocumentErrorSchemaUnavailable
	// DocumentErrorInvalidSchema marks YANG schema
	// validation rejections.
	DocumentErrorInvalidSchema
	// DocumentErrorInvalidJSON marks malformed
	// RFC 7951 JSON documents.
	DocumentErrorInvalidJSON
)

// DocumentValidationError wraps a document
// validation failure with its failure stage.
type DocumentValidationError struct {
	Kind DocumentErrorKind
	Err  error
}

// Error returns the underlying validation message.
//
// It returns an empty string when Err is nil so
// diagnostics never panic on zero-value errors.
//
// Example:
//
//	"unknown leaf"
func (e *DocumentValidationError) Error() string {
	if e.Err == nil {
		return ""
	}

	return e.Err.Error()
}

// Unwrap exposes the underlying error for
// [errors.Is] and [errors.As] checks.
//
// Callers use Unwrap through standard library
// error inspection helpers without type-asserting
// provider adapter errors.
//
// Example:
//
//	[errors.Is] inspects e.Err against target.
func (e *DocumentValidationError) Unwrap() error {
	return e.Err
}

// DocumentValidator validates and decodes a
// comment-free RFC 7951 JSON network document.
type DocumentValidator interface {
	ValidateAndDecode(standard []byte) (*networkjson.Config, error)
}

// ReleaseClient fetches release manifest bytes
// from a remote HTTP endpoint.
type ReleaseClient interface {
	Fetch(ctx context.Context, rawURL string) ([]byte, error)
}

// Dependencies supplies external adapters for
// release downloads and YANG document validation.
type Dependencies struct {
	ReleaseClient ReleaseClient
	Validator     DocumentValidator
}
