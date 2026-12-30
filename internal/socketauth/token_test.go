package socketauth

import (
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

func TestEnabledMatchesPlatform(t *testing.T) {
	if got, want := Enabled(), runtime.GOOS == "windows"; got != want {
		t.Fatalf("Enabled() = %v, want %v on %s", got, want, runtime.GOOS)
	}
}

func TestTokenGenerationParseCompareAndFileRotation(t *testing.T) {
	first, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken: %v", err)
	}
	if len(first.String()) != 64 {
		t.Fatalf("token hex length = %d, want 64", len(first.String()))
	}
	parsed, err := ParseToken(first.String())
	if err != nil {
		t.Fatalf("ParseToken: %v", err)
	}
	if !parsed.Equal(first) {
		t.Fatal("parsed token does not equal generated token")
	}
	second, err := GenerateToken()
	if err != nil {
		t.Fatalf("GenerateToken second: %v", err)
	}
	if first.Equal(second) {
		t.Fatal("two generated tokens are equal")
	}
	if first.Equal(Token{}) {
		t.Fatal("generated token must not be all zeroes")
	}

	for _, bad := range []string{"", "00", strings.Repeat("z", 64), strings.Repeat("a", 63), strings.Repeat("a", 65)} {
		if _, err := ParseToken(bad); err == nil {
			t.Fatalf("ParseToken(%q) succeeded, want reject", bad)
		}
	}

	dir := t.TempDir()
	sock := filepath.Join(dir, "control.sock")
	written, err := WriteTokenFile(sock)
	if err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	read, err := ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}
	if !read.Equal(written) {
		t.Fatal("ReadTokenFile did not return the written token")
	}
	if runtime.GOOS != "windows" {
		info, err := os.Stat(TokenPath(sock))
		if err != nil {
			t.Fatalf("stat token file: %v", err)
		}
		if info.Mode().Perm() != 0o600 {
			t.Fatalf("token file mode = %o, want 600", info.Mode().Perm())
		}
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "control.sock.token" {
		t.Fatalf("unexpected token directory entries: %v", entries)
	}

	rotated, err := WriteTokenFile(sock)
	if err != nil {
		t.Fatalf("WriteTokenFile rotate: %v", err)
	}
	if rotated.Equal(written) {
		t.Fatal("rotated token equals previous token")
	}
	read, err = ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile after rotation: %v", err)
	}
	if !read.Equal(rotated) {
		t.Fatal("ReadTokenFile did not return the rotated token")
	}
	if read.Equal(written) {
		t.Fatal("old token still accepted after rotation")
	}

	if err := RemoveTokenFile(sock); err != nil {
		t.Fatalf("RemoveTokenFile: %v", err)
	}
	if _, err := ReadTokenFile(sock); err == nil {
		t.Fatal("ReadTokenFile succeeded after removal")
	}
	if err := RemoveTokenFile(sock); err != nil {
		t.Fatalf("RemoveTokenFile second: %v", err)
	}

	if err := os.WriteFile(TokenPath(sock), []byte("not-a-token\n"), 0o600); err != nil {
		t.Fatalf("write malformed token file: %v", err)
	}
	if _, err := ReadTokenFile(sock); err == nil {
		t.Fatal("ReadTokenFile accepted malformed token")
	}
	if _, err := NewServerCredential(""); err == nil {
		t.Fatal("NewServerCredential accepted empty socket path")
	}
}

func handshake(cred *ServerCredential, sock string) error {
	client, server := net.Pipe()
	defer client.Close()
	serverDone := make(chan error, 1)
	go func() {
		serverDone <- cred.AuthenticateConn(server)
	}()
	clientErr := AuthenticateClient(client, sock)
	if clientErr != nil {
		_ = server.Close()
		<-serverDone
		return clientErr
	}
	err := <-serverDone
	_ = server.Close()
	return err
}

func TestServerCredentialHandshakeRotationAndDeletion(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "adapter.sock")
	first, err := NewServerCredential(sock)
	if err != nil {
		t.Fatalf("NewServerCredential: %v", err)
	}
	if err := handshake(first, sock); err != nil {
		t.Fatalf("handshake with first credential: %v", err)
	}
	firstToken, err := ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile first: %v", err)
	}

	// Simulate a restart while the first server object still exists: the new
	// server writes a fresh token and the old token must stop authenticating.
	second, err := NewServerCredential(sock)
	if err != nil {
		t.Fatalf("NewServerCredential rotate: %v", err)
	}
	secondToken, err := ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile second: %v", err)
	}
	if secondToken.Equal(firstToken) {
		t.Fatal("rotated server token equals previous token")
	}
	if err := handshake(first, sock); err == nil {
		t.Fatal("old server credential accepted a new token")
	}
	if err := handshake(second, sock); err != nil {
		t.Fatalf("new server credential rejected new token: %v", err)
	}

	// Closing the old credential must not delete the rotated token file.
	if err := first.Close(); err != nil {
		t.Fatalf("first Close: %v", err)
	}
	if _, err := ReadTokenFile(sock); err != nil {
		t.Fatalf("first Close removed rotated token file: %v", err)
	}
	if err := handshake(second, sock); err != nil {
		t.Fatalf("second credential failed after first Close: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second Close: %v", err)
	}
	if _, err := os.Stat(TokenPath(sock)); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("token file still exists after server Close: %v", err)
	}
	if err := second.Close(); err != nil {
		t.Fatalf("second Close idempotent: %v", err)
	}
}

func TestMissingMalformedAndOversizedTokensRejected(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "status.sock")
	cred, err := NewServerCredential(sock)
	if err != nil {
		t.Fatalf("NewServerCredential: %v", err)
	}
	defer cred.Close()

	// Missing token file fails closed on the client without writing.
	if err := RemoveTokenFile(sock); err != nil {
		t.Fatalf("RemoveTokenFile: %v", err)
	}
	if err := handshake(cred, sock); err == nil {
		t.Fatal("handshake succeeded without a token file")
	}

	// Wrong token line is rejected by the server.
	client, server := net.Pipe()
	writeDone := make(chan error, 1)
	go func() {
		_, err := io.WriteString(client, strings.Repeat("0", 64)+"\n")
		writeDone <- err
	}()
	if err := cred.AuthenticateConn(server); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("wrong token error = %v, want ErrCredentialRejected", err)
	}
	_ = client.Close()
	<-writeDone
	_ = server.Close()

	// A missing handshake line (immediate close) is rejected.
	client, server = net.Pipe()
	_ = client.Close()
	if err := cred.AuthenticateConn(server); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("missing token error = %v, want ErrCredentialRejected", err)
	}
	_ = server.Close()

	// An oversized line without a newline is rejected without hanging.
	client, server = net.Pipe()
	go func() {
		_, _ = client.Write([]byte(strings.Repeat("a", 80)))
		_ = client.Close()
	}()
	if err := cred.AuthenticateConn(server); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("oversized token error = %v, want ErrCredentialRejected", err)
	}
	_ = server.Close()

	// A nil credential always fails closed.
	var nilCred *ServerCredential
	nilClient, nilServer := net.Pipe()
	_ = nilClient.Close()
	if err := nilCred.AuthenticateConn(nilServer); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("nil credential error = %v, want ErrCredentialRejected", err)
	}
	_ = nilServer.Close()

	// The server rejects a tampered token file presented by a client.
	if err := os.WriteFile(TokenPath(sock), []byte(strings.Repeat("1", 64)+"\n"), 0o600); err != nil {
		t.Fatalf("write tampered token file: %v", err)
	}
	if err := handshake(cred, sock); !errors.Is(err, ErrCredentialRejected) {
		t.Fatalf("tampered token error = %v, want ErrCredentialRejected", err)
	}
}

func TestAuthenticateConnDoesNotConsumeProtocolPayload(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "control.sock")
	cred, err := NewServerCredential(sock)
	if err != nil {
		t.Fatalf("NewServerCredential: %v", err)
	}
	defer cred.Close()
	token, err := ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}

	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	writeDone := make(chan error, 1)
	go func() {
		_, err := client.Write([]byte(token.String() + "\n{\"type\":\"hello\"}\n"))
		writeDone <- err
	}()
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	if err := cred.AuthenticateConn(server); err != nil {
		t.Fatalf("AuthenticateConn: %v", err)
	}
	buf := make([]byte, len("{\"type\":\"hello\"}\n"))
	if _, err := io.ReadFull(server, buf); err != nil {
		t.Fatalf("read payload after handshake: %v", err)
	}
	if string(buf) != "{\"type\":\"hello\"}\n" {
		t.Fatalf("payload after handshake = %q", buf)
	}
	<-writeDone
}

func TestConcurrentRotationAndCleanupKeepsNewCredential(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "race.sock")
	for i := 0; i < 100; i++ {
		first, err := NewServerCredential(sock)
		if err != nil {
			t.Fatalf("iteration %d NewServerCredential first: %v", i, err)
		}
		start := make(chan struct{})
		type result struct {
			cred *ServerCredential
			err  error
		}
		secondCh := make(chan result, 1)
		closeErrCh := make(chan error, 1)
		go func() {
			<-start
			cred, err := NewServerCredential(sock)
			secondCh <- result{cred: cred, err: err}
		}()
		go func() {
			<-start
			closeErrCh <- first.Close()
		}()
		close(start)
		secondRes := <-secondCh
		closeErr := <-closeErrCh
		if secondRes.err != nil {
			t.Fatalf("iteration %d NewServerCredential second: %v", i, secondRes.err)
		}
		if closeErr != nil {
			t.Fatalf("iteration %d first.Close: %v", i, closeErr)
		}
		got, err := ReadTokenFile(sock)
		if err != nil {
			t.Fatalf("iteration %d ReadTokenFile after concurrent rotation: %v", i, err)
		}
		second := secondRes.cred
		if got != second.token {
			t.Fatalf("iteration %d surviving token does not match new server credential", i)
		}
		if err := handshake(second, sock); err != nil {
			t.Fatalf("iteration %d new credential handshake: %v", i, err)
		}
		if err := second.Close(); err != nil {
			t.Fatalf("iteration %d second.Close: %v", i, err)
		}
	}
}

func TestServerCredentialCloseReportsCleanupErrors(t *testing.T) {
	dir := t.TempDir()
	sock := filepath.Join(dir, "cleanup.sock")
	cred, err := NewServerCredential(sock)
	if err != nil {
		t.Fatalf("NewServerCredential: %v", err)
	}
	if err := os.Remove(TokenPath(sock)); err != nil {
		t.Fatalf("remove token file: %v", err)
	}
	if err := os.Mkdir(TokenPath(sock), 0o700); err != nil {
		t.Fatalf("create directory at token path: %v", err)
	}
	if err := cred.Close(); err == nil {
		t.Fatal("Close succeeded despite unreadable token path")
	}
}
