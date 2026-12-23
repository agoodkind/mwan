package checks

import "testing"

func TestAllWorklogChecksMapped(t *testing.T) {
	entries := All()
	if err := ValidateRegistry(entries); err != nil {
		t.Fatalf("ValidateRegistry failed: %v", err)
	}
}

func TestValidateRegistryRejectsMissingRow(t *testing.T) {
	entries := All()[:ExpectedWorklogRowCount-1]
	if err := ValidateRegistry(entries); err == nil {
		t.Fatal("ValidateRegistry accepted missing row, want error")
	}
}
