package transport

import (
	"errors"
	"io"
	"strings"
	"testing"
)

func TestConnectionErrorPreservesCauseAndStderr(t *testing.T) {
	err := ConnectionError{
		Host:       "card",
		Cause:      io.EOF,
		StderrTail: "permission denied\n",
	}

	if !errors.Is(err, io.EOF) {
		t.Fatal("expected errors.Is(err, io.EOF) to be true")
	}

	text := err.Error()
	if !strings.Contains(text, "card") || !strings.Contains(text, "permission denied") {
		t.Fatalf("unexpected error text: %q", text)
	}
}
