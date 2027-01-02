package httpclient_test

import (
	"context"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	httpclient "goodkind.io/mwan/provider/internal/http"
)

func TestClientFetchSuccessAndStatusError(t *testing.T) {
	t.Parallel()

	server := httptest.NewServer(
		http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
			if request.URL.Path == "/ok" {
				_, _ = writer.Write([]byte("checksum-data"))

				return
			}

			http.NotFound(writer, request)
		}),
	)
	t.Cleanup(server.Close)

	client := httpclient.NewClient(5 * time.Second)

	body, err := client.Fetch(context.Background(), server.URL+"/ok")
	if err != nil {
		t.Fatalf("Fetch(/ok) failed: %v", err)
	}

	if string(body) != "checksum-data" {
		t.Fatalf("body = %q, want %q", string(body), "checksum-data")
	}

	if _, err := client.Fetch(context.Background(), server.URL+"/missing"); err == nil {
		t.Fatal("expected error for HTTP 404, got nil")
	}
}
