// Package tests registers all runnable mwan-fieldtest
// test definitions.
//
// Example:
//
//	mwan-fieldtest list prints every test returned by
//	tests.All().
package tests

import "goodkind.io/mwan/fieldtest/internal/harness"

// All returns the ordered list of registered
// mwan-fieldtest tests.
//
// Callstack: start > cli > [tests]
//
// Called by:
//
//	main (cmd/mwan-fieldtest/main.go)
//
// What it does:
//  1. Returns the registered tests slice, which is
//     empty until individual test cases are added.
//
// Example:
//
//	When no tests are registered yet, mwan-fieldtest
//	list reports zero tests and exits 0.
func All() []harness.Test {
	return nil
}
