// Package httpclient implements HTTP downloads
// for the MWAN OpenTofu provider.
package httpclient

import (
	"context"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net/http"
	"time"
)

const (
	// DefaultTimeout caps each release manifest
	// download request.
	DefaultTimeout = 2 * time.Minute

	maxResponseBytes = 1 << 20
)

var errUnexpectedHTTPStatus = errors.New("unexpected HTTP status")

// Client downloads release manifest files over
// HTTP using a bounded timeout and size limit.
type Client struct {
	client *http.Client
}

// NewClient creates an HTTP Client with timeout.
//
// Callstack: start > [http client] > provider
//
// Called by:
//
//	main (provider/main.go)
//
// What it does:
//  1. Uses DefaultTimeout when timeout is zero
//     or negative.
//  2. Builds an HTTP Client wrapping a standard
//     [http.Client] with that timeout.
//
// Example:
//
//	timeout: 2m0s -> Client with 2 minute timeout.
func NewClient(timeout time.Duration) *Client {
	if timeout <= 0 {
		timeout = DefaultTimeout
	}

	return &Client{
		client: &http.Client{
			Transport:     nil,
			CheckRedirect: nil,
			Jar:           nil,
			Timeout:       timeout,
		},
	}
}

// Fetch downloads rawURL with ctx and returns the
// response body when the server returns HTTP 200.
//
// Callstack: provider > release > [http client]
//
// Called by:
//
//	release.Resolve (release.go)
//
// Calls:
//   - [http.NewRequestWithContext]
//   - [io.ReadAll]
//
// What it does:
//  1. Sends an HTTP GET request for rawURL.
//  2. Rejects any non-200 HTTP status code.
//  3. Reads up to 1 MiB of response bytes.
//
// Example:
//
//	rawURL: "https://example.invalid/checksums.txt"
//	returns raw sha256sum text bytes.
func (c *Client) Fetch(ctx context.Context, rawURL string) ([]byte, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		slog.ErrorContext(ctx, "build HTTP request failed", "url", rawURL, "err", err)

		return nil, fmt.Errorf("build request for %s: %w", rawURL, err)
	}

	response, err := c.client.Do(request)
	if err != nil {
		slog.ErrorContext(ctx, "HTTP GET failed", "url", rawURL, "err", err)

		return nil, fmt.Errorf("fetch %s: %w", rawURL, err)
	}

	defer func() {
		_ = response.Body.Close()
	}()

	if response.StatusCode != http.StatusOK {
		slog.ErrorContext(
			ctx,
			"HTTP GET returned unexpected status",
			"url",
			rawURL,
			"status",
			response.StatusCode,
			"err",
			errUnexpectedHTTPStatus,
		)

		return nil, fmt.Errorf(
			"fetch %s (HTTP %d): %w",
			rawURL,
			response.StatusCode,
			errUnexpectedHTTPStatus,
		)
	}

	body, err := io.ReadAll(io.LimitReader(response.Body, maxResponseBytes))
	if err != nil {
		slog.ErrorContext(ctx, "read HTTP response failed", "url", rawURL, "err", err)

		return nil, fmt.Errorf("read response from %s: %w", rawURL, err)
	}

	return body, nil
}
