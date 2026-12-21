// Package testsmtp runs a local SMTP receiver for delivery integration tests.
package testsmtp

import (
	"bytes"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"mime"
	"mime/multipart"
	"mime/quotedprintable"
	"net"
	"net/mail"
	"net/textproto"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"goodkind.io/mwan/daemon/internal/clock"
)

const (
	messageBufferCapacity = 128
	smtpSessionTimeout    = 30 * time.Second
)

// Server accepts real SMTP sessions and retains each accepted message for
// test assertions.
type Server struct {
	listener net.Listener
	mu       sync.Mutex
	reject   bool
	paused   chan struct{}
	resume   chan struct{}
	Messages chan []byte
	Path     string
}

// Start launches a local SMTP receiver and writes a matching msmtprc file
// for email delivery integration tests until t.Cleanup closes the listener.
//
// It binds an ephemeral loopback TCP port, spawns an accept loop that
// buffers accepted messages in Server.Messages, and calls t.Fatal if
// binding or writing the msmtprc file fails.
//
// Example:
//
//	Input:  email delivery test starts a local SMTP receiver
//	Output: Server listening on 127.0.0.1 with Server.Path msmtprc file.
func Start(t *testing.T) *Server {
	t.Helper()
	var listenConfig net.ListenConfig
	listener, err := listenConfig.Listen(t.Context(), "tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}

	server := &Server{
		listener: listener,
		mu:       sync.Mutex{},
		reject:   false,
		paused:   nil,
		resume:   nil,
		Messages: make(chan []byte, messageBufferCapacity),
		Path:     filepath.Join(t.TempDir(), "msmtprc"),
	}
	address, ok := listener.Addr().(*net.TCPAddr)
	if !ok {
		t.Fatalf("SMTP listener returned address type %T", listener.Addr())
	}

	text := fmt.Sprintf(
		"account local\nhost 127.0.0.1\nport %d\n"+
			"from sender@example.com\nuser test\npassword test\n"+
			"tls off\ntls_starttls off\naccount default : local\n",
		address.Port,
	)
	if err := os.WriteFile(server.Path, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}

	t.Cleanup(func() { _ = listener.Close() })
	slog.Info("SMTP test receiver started", "address", listener.Addr().String())
	go func() {
		defer func() {
			if recovered := recover(); recovered != nil {
				slog.Error("SMTP accept loop panicked", "error", fmt.Sprint(recovered))
				t.Errorf("SMTP accept loop panicked: %v", recovered)
			}
		}()

		for {
			connection, err := listener.Accept()
			if err != nil {
				return
			}

			go func() {
				defer func() {
					if recovered := recover(); recovered != nil {
						slog.Error("SMTP session panicked", "error", fmt.Sprint(recovered))
						t.Errorf("SMTP session panicked: %v", recovered)
					}
				}()
				if err := server.receive(connection); err != nil && !errors.Is(err, io.EOF) {
					slog.Error(
						"SMTP receiver session failed",
						"address",
						connection.RemoteAddr().String(),
						"error",
						err,
					)
					t.Errorf("SMTP receiver: %v", err)
				}
			}()
		}
	}()

	return server
}

// Reject toggles temporary 451 delivery failures on subsequent SMTP DATA
// commands during email retry and failure-handling integration tests.
//
// Setting reject to true causes Server.receive to reply with "451 temporary
// delivery failure" instead of queuing the message on Server.Messages;
// setting reject to false restores normal 250 acceptance. The flag is
// guarded by Server.mu so tests may toggle it concurrently with deliveries.
//
// Example:
//
//	Input:  rejection enabled on local SMTP server before alert retry test
//	Output: SMTP DATA receives "451 temporary delivery failure" reply.
func (server *Server) Reject(reject bool) {
	server.mu.Lock()
	defer server.mu.Unlock()
	server.reject = reject
}

// PauseDelivery holds the SMTP DATA reply until the returned release
// function runs during concurrent email-delivery tests.
//
// When a message body arrives, received is signaled before blocking on
// release. Calling release is idempotent and unblocks the pending DATA
// command so the server replies 250 or 451.
//
// Example:
//
//	Input:  test pauses delivery before sending an alert email
//	Output: received signals on DATA arrival and release resumes 250 reply.
func (server *Server) PauseDelivery() (received <-chan struct{}, release func()) {
	paused, resume := make(chan struct{}, 1), make(chan struct{})
	server.mu.Lock()
	server.paused, server.resume = paused, resume
	server.mu.Unlock()
	var once sync.Once

	return paused, func() {
		once.Do(func() {
			server.mu.Lock()
			server.paused, server.resume = nil, nil
			close(resume)
			server.mu.Unlock()
		})
	}
}

// Next waits for the next accepted SMTP message from Server.Messages during
// delivery integration tests.
//
// It returns the raw RFC 5322 message bytes as soon as one arrives, or
// calls t.Fatal if smtpSessionTimeout (30s) elapses without a delivery.
//
// Example:
//
//	Input:  notifier sends WAN down alert to loopback SMTP receiver
//	Output: raw RFC 5322 message bytes returned within 30s timeout.
func (server *Server) Next(t *testing.T) []byte {
	t.Helper()
	select {
	case data := <-server.Messages:
		return data
	case <-time.After(smtpSessionTimeout):
		t.Fatal("SMTP did not accept a message")

		return nil
	}
}

func (server *Server) receive(connection net.Conn) error {
	defer connection.Close()
	if err := connection.SetDeadline(clock.Real{}.Now().Add(smtpSessionTimeout)); err != nil {
		slog.Error("set SMTP receiver deadline failed", "error", err)

		return fmt.Errorf("set SMTP receiver deadline: %w", err)
	}

	protocol := textproto.NewConn(connection)
	if err := protocol.PrintfLine("220 localhost SMTP"); err != nil {
		return fmt.Errorf("write SMTP greeting: %w", err)
	}

	for {
		line, err := protocol.ReadLine()
		if err != nil {
			return fmt.Errorf("read SMTP command: %w", err)
		}

		switch {
		case strings.HasPrefix(line, "EHLO"):
			err = protocol.PrintfLine("250-localhost\r\n250 AUTH PLAIN")
		case strings.HasPrefix(line, "AUTH"):
			err = protocol.PrintfLine("235 authenticated")
		case line == "DATA":
			if err := protocol.PrintfLine("354 send data"); err != nil {
				return fmt.Errorf("write SMTP DATA reply: %w", err)
			}

			data, readError := io.ReadAll(protocol.DotReader())
			if readError != nil {
				return fmt.Errorf("read SMTP message: %w", readError)
			}

			server.mu.Lock()
			reject := server.reject
			paused, resume := server.paused, server.resume
			server.mu.Unlock()
			if resume != nil {
				select {
				case paused <- struct{}{}:
				default:
				}

				<-resume
			}

			if reject {
				err = protocol.PrintfLine("451 temporary delivery failure")
			} else {
				server.Messages <- data
				err = protocol.PrintfLine("250 accepted")
			}
		case line == "QUIT":
			if err := protocol.PrintfLine("221 closing"); err != nil {
				return fmt.Errorf("write SMTP closing reply: %w", err)
			}

			return nil
		default:
			err = protocol.PrintfLine("250 accepted")
		}

		if err != nil {
			return fmt.Errorf("write SMTP command reply: %w", err)
		}
	}
}

// HTML decodes a raw RFC 5322 MIME message returned by Server.Next and
// extracts its text/html part for email-content assertions.
//
// It recursively traverses multipart bodies, decodes quoted-printable and
// base64 transfer encodings, and calls t.Fatal on malformed MIME headers or
// read failures.
//
// Example:
//
//	Input:  multipart RFC 5322 message bytes captured by Server.Next
//	Output: decoded text/html body string for alert content assertions.
func HTML(t *testing.T, data []byte) string {
	t.Helper()
	message, err := mail.ReadMessage(bytes.NewReader(data))
	if err != nil {
		t.Fatal(err)
	}

	text, err := htmlPart(
		message.Header.Get("Content-Type"),
		message.Header.Get("Content-Transfer-Encoding"),
		message.Body,
	)
	if err != nil {
		t.Fatal(err)
	}

	return text
}

func htmlPart(contentType, encoding string, body io.Reader) (string, error) {
	mediaType, parameters, err := mime.ParseMediaType(contentType)
	if err != nil {
		slog.Error("parse message content type failed", "content_type", contentType, "error", err)

		return "", fmt.Errorf("parse message content type: %w", err)
	}

	if strings.HasPrefix(mediaType, "multipart/") {
		reader := multipart.NewReader(body, parameters["boundary"])

		for {
			part, err := reader.NextPart()
			if errors.Is(err, io.EOF) {
				return "", nil
			}

			if err != nil {
				slog.Error("read MIME message part failed", "error", err)

				return "", fmt.Errorf("read MIME part: %w", err)
			}

			text, err := htmlPart(
				part.Header.Get("Content-Type"),
				part.Header.Get("Content-Transfer-Encoding"),
				part,
			)
			if err != nil || text != "" {
				return text, err
			}
		}
	}

	if mediaType != "text/html" {
		return "", nil
	}

	if encoding == "quoted-printable" {
		body = quotedprintable.NewReader(body)
	}

	if encoding == "base64" {
		body = base64.NewDecoder(base64.StdEncoding, body)
	}

	data, err := io.ReadAll(body)
	if err != nil {
		slog.Error("decode HTML message failed", "encoding", encoding, "error", err)

		return "", fmt.Errorf("decode HTML message: %w", err)
	}

	return string(data), nil
}
