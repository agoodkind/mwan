// Package yangvalidator validates RFC 7951
// network documents against the embedded YANG
// schema via libyang.
package yangvalidator

import (
	"errors"

	"goodkind.io/mwan/daemon/networkjson"
	"goodkind.io/mwan/daemon/networkload"
	"goodkind.io/mwan/daemon/yangschema"
	"goodkind.io/mwan/provider/internal/provider"
)

// Validator validates standard JSON network
// documents with the embedded YANG schema.
type Validator struct{}

// NewValidator creates a YANG document validator.
//
// Callstack: start > [yang validator] > provider
//
// Called by:
//
//	main (provider/main.go)
//
// What it does:
//  1. Returns a stateless Validator backed by
//     yangschema.LoadEmbedded and networkload.
//
// Example:
//
//	Returns a Validator ready to check RFC 7951
//	JSON documents in mwan_network reads.
func NewValidator() *Validator {
	return &Validator{}
}

// ValidateAndDecode validates standard JSON
// against the embedded YANG schema and decodes
// the resulting network configuration.
//
// Callstack: provider > network data > [yang]
//
// Called by:
//
//	networkDataSource.Read (document_data_source.go)
//
// Calls:
//   - yangschema.LoadEmbedded (embedded.go)
//   - networkload.ValidateAndDecodeStandard
//     (load.go)
//
// What it does:
//  1. Loads the embedded YANG schema and closes
//     it before returning.
//  2. Validates and decodes standard JSON into a
//     networkjson.Config value.
//  3. Classifies schema, JSON, and config errors
//     into DocumentValidationError kinds.
//
// Example:
//
//	Valid RFC 7951 JSON returns decoded interfaces
//	and routes; invalid YANG returns
//	DocumentErrorInvalidSchema.
func (v *Validator) ValidateAndDecode(standard []byte) (*networkjson.Config, error) {
	networkSchema, err := yangschema.LoadEmbedded()
	if err != nil {
		return nil, &provider.DocumentValidationError{
			Kind: provider.DocumentErrorSchemaUnavailable,
			Err:  err,
		}
	}

	defer networkSchema.Close()

	config, err := networkload.ValidateAndDecodeStandard(standard, networkSchema)
	if err != nil {
		if rejected, ok := errors.AsType[*networkload.SchemaError](err); ok {
			return nil, &provider.DocumentValidationError{
				Kind: provider.DocumentErrorInvalidSchema,
				Err:  rejected.Unwrap(),
			}
		}

		if malformed, ok := errors.AsType[*networkload.JSONError](err); ok {
			return nil, &provider.DocumentValidationError{
				Kind: provider.DocumentErrorInvalidJSON,
				Err:  malformed.Unwrap(),
			}
		}

		return nil, &provider.DocumentValidationError{
			Kind: provider.DocumentErrorInvalidConfig,
			Err:  err,
		}
	}

	return config, nil
}
