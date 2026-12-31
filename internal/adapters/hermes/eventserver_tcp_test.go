package hermes

import (
	"bytes"
	"io"
	"log/slog"
	"net"
	"os"
	"strings"
	"testing"
	"time"
)

// The TCP shim listener is the Windows transport (CPython on Windows has no
// socket.AF_UNIX). It must require the same token handshake as the Unix
// socket and keep an authenticated connection open for event lines.
func TestShimServerTCPTokenHandshake(t *testing.T) {
	s := &Sidecar{log: slog.New(slog.NewTextHandler(io.Discard, nil))}
	srv, err := startShimServerTCP(s)
	if err != nil {
		t.Fatalf("startShimServerTCP: %v", err)
	}
	defer func() { _ = srv.Close() }()

	addr := strings.TrimPrefix(srv.SocketPath(), "tcp://")
	if !strings.HasPrefix(srv.SocketPath(), "tcp://127.0.0.1:") || addr == "" {
		t.Fatalf("unexpected env value %q", srv.SocketPath())
	}
	tokRaw, err := os.ReadFile(srv.TokenFile())
	if err != nil {
		t.Fatalf("read token file: %v", err)
	}
	tok := bytes.TrimSpace(tokRaw)
	if len(tok) != 64 {
		t.Fatalf("token length = %d, want 64", len(tok))
	}

	// Wrong token must be rejected (connection closed by the server).
	bad, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial bad: %v", err)
	}
	if _, err := bad.Write([]byte("deadbeef\n")); err != nil {
		t.Fatalf("write bad token: %v", err)
	}
	_ = bad.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 16)
	if _, err := bad.Read(buf); err == nil {
		t.Fatal("wrong token connection was not closed")
	}
	_ = bad.Close()

	// Correct token must be accepted and the connection kept open.
	good, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial good: %v", err)
	}
	defer func() { _ = good.Close() }()
	if _, err := good.Write(append(tok, '\n')); err != nil {
		t.Fatalf("write good token: %v", err)
	}
	_ = good.SetReadDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := good.Read(buf); err == nil {
		t.Fatal("good token connection was closed")
	}
}
