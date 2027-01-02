package yangvalidator_test

import (
	"errors"
	"testing"

	"goodkind.io/mwan/provider/internal/provider"
	yangvalidator "goodkind.io/mwan/provider/internal/yang"
)

func TestValidatorRejectsInvalidSchema(t *testing.T) {
	t.Parallel()

	validator := yangvalidator.NewValidator()
	_, err := validator.ValidateAndDecode([]byte(`{"unknown-module:root":{}}`))
	if err == nil {
		t.Fatal("expected validation error, got nil")
	}

	validationErr, ok := errors.AsType[*provider.DocumentValidationError](err)
	if !ok {
		t.Fatalf("error type = %T, want *provider.DocumentValidationError", err)
	}

	if validationErr.Kind != provider.DocumentErrorInvalidSchema {
		t.Fatalf("kind = %v, want DocumentErrorInvalidSchema", validationErr.Kind)
	}
}
