// Package socketauth implements the Windows local-socket token credential.
//
// Unix platforms keep their kernel peer-credential checks and never create or
// consult token files. On Windows each socket server writes a random 256-bit
// token to a sibling "<socket>.token" file and each client presents that token
// as the first newline-terminated line of the connection before any request.
//
// On Windows the token file is created with a protected DACL granting full
// access only to the current process user SID, and that DACL is verified
// before any token bytes are written. Creation fails closed if the protected
// file cannot be created and verified. Temporary socket directories created
// by adapter-check and the Hermes shim event server are created with the same
// owner-only protection. Unix callers still use mode 0600/0700.
//
// Protection boundary: the token is a bearer secret for same-machine access.
// It protects the socket from other Windows users, not from processes running
// as the same user; owner-only file ACLs do not defend against a compromised
// same-user process or administrator/SYSTEM access.
package socketauth

import (
	"crypto/rand"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

const (
	// TokenBytes is the token size in bytes (256 bits).
	TokenBytes = 32
	// tokenHexLen is the length of the canonical lowercase hex token line.
	tokenHexLen = TokenBytes * 2
	// maxTokenLineBytes allows the optional CR before the terminating LF.
	maxTokenLineBytes = tokenHexLen + 1

	handshakeTimeout = 5 * time.Second
)

// ErrCredentialRejected reports a missing, malformed, or wrong socket token.
var ErrCredentialRejected = errors.New("socket credential rejected")

// Token is a 256-bit connection credential.
type Token [TokenBytes]byte

// GenerateToken returns a fresh random 256-bit token.
func GenerateToken() (Token, error) {
	var t Token
	if _, err := io.ReadFull(rand.Reader, t[:]); err != nil {
		return Token{}, fmt.Errorf("socket credential: generating token: %w", err)
	}
	return t, nil
}

// String returns the canonical lowercase hex encoding of t.
func (t Token) String() string {
	return hex.EncodeToString(t[:])
}

// Equal compares two tokens in constant time.
func (t Token) Equal(other Token) bool {
	return subtle.ConstantTimeCompare(t[:], other[:]) == 1
}

// ParseToken decodes a canonical 64-character hex token. Any other shape is
// rejected.
func ParseToken(s string) (Token, error) {
	var t Token
	if len(s) != tokenHexLen {
		return t, ErrCredentialRejected
	}
	raw, err := hex.DecodeString(s)
	if err != nil || len(raw) != TokenBytes {
		return t, ErrCredentialRejected
	}
	copy(t[:], raw)
	return t, nil
}

// TokenPath returns the sibling token file path for a socket path.
func TokenPath(socketPath string) string {
	return socketPath + ".token"
}

// WriteTokenFile generates a fresh token, writes it to the socket's sibling
// token file atomically, and returns the token. Overwriting an existing file
// rotates the token under the token path lock. On Windows the temporary token
// file is created with a protected owner-only DACL and verified before any
// token bytes are written; any failure removes it and fails closed.
func WriteTokenFile(socketPath string) (Token, error) {
	token, err := GenerateToken()
	if err != nil {
		return Token{}, err
	}
	path := TokenPath(socketPath)
	if err := withTokenLock(path, func() error {
		return writeTokenFile(path, token)
	}); err != nil {
		return Token{}, err
	}
	return token, nil
}

func writeTokenFile(path string, token Token) error {
	dir := filepath.Dir(path)
	tmp, err := createPrivateTempFile(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return fmt.Errorf("socket credential: creating token file: %w", err)
	}
	tmpName := tmp.Name()
	removeTemp := func() { _ = os.Remove(tmpName) }
	if err := tmp.Close(); err != nil {
		removeTemp()
		return fmt.Errorf("socket credential: closing token file: %w", err)
	}
	// Protection was applied when the temp file was created; verify it again
	// while the file is still empty, before any token bytes are written.
	if err := verifyTokenFile(tmpName); err != nil {
		removeTemp()
		return fmt.Errorf("socket credential: securing token file: %w", err)
	}
	f, err := os.OpenFile(tmpName, os.O_WRONLY|os.O_TRUNC, 0)
	if err != nil {
		removeTemp()
		return fmt.Errorf("socket credential: opening token file: %w", err)
	}
	if _, err := io.WriteString(f, token.String()+"\n"); err != nil {
		_ = f.Close()
		removeTemp()
		return fmt.Errorf("socket credential: writing token file: %w", err)
	}
	if err := f.Close(); err != nil {
		removeTemp()
		return fmt.Errorf("socket credential: closing token file: %w", err)
	}
	if err := os.Rename(tmpName, path); err != nil {
		removeTemp()
		return fmt.Errorf("socket credential: installing token file: %w", err)
	}
	if err := verifyTokenFile(path); err != nil {
		_ = os.Remove(path)
		return fmt.Errorf("socket credential: verifying token file protection: %w", err)
	}
	return nil
}

// SecurePrivateDir restricts dir to the current user: mode 0700 on Unix, or a
// protected owner-only Windows DACL on Windows. On Windows it fails closed if
// the DACL cannot be established and verified.
func SecurePrivateDir(dir string) error {
	return securePrivateDir(dir)
}

// VerifyPrivateDir verifies that dir has owner-only protection. On Unix this
// is a no-op (mode checks are enforced by callers); on Windows it verifies the
// protected owner-only DACL.
func VerifyPrivateDir(dir string) error {
	return verifyPrivateDir(dir)
}

// VerifyPrivateFile verifies that path has owner-only protection. On Unix this
// is a no-op (mode checks are enforced by callers); on Windows it verifies the
// protected owner-only DACL.
func VerifyPrivateFile(path string) error {
	return verifyTokenFile(path)
}

// CreatePrivateTempFile creates a uniquely named temporary file in dir with
// owner-only protection applied from creation (0600 on Unix, a protected
// owner-only DACL on Windows) and verified before it is returned.
func CreatePrivateTempFile(dir, pattern string) (*os.File, error) {
	return createPrivateTempFile(dir, pattern)
}

// MkdirTempPrivate creates a new temporary directory like os.MkdirTemp and
// gives it owner-only protection from creation: mode 0700 on Unix, or a
// protected owner-only DACL applied in the creation call and verified before
// it returns on Windows.
func MkdirTempPrivate(base, pattern string) (string, error) {
	return mkdirTempPrivate(base, pattern)
}

var tokenProcessMu sync.Mutex

// withTokenLock serializes token replacement and cleanup for one token path
// across goroutines and, on Windows, across processes using a named mutex.
func withTokenLock(path string, fn func() error) error {
	tokenProcessMu.Lock()
	defer tokenProcessMu.Unlock()
	unlock, err := lockTokenPath(path)
	if err != nil {
		return fmt.Errorf("socket credential: locking token path: %w", err)
	}
	defer unlock()
	return fn()
}

// ReadTokenFile reads and validates a socket's sibling token file. Missing,
// empty, or malformed files fail closed.
func ReadTokenFile(socketPath string) (Token, error) {
	path := TokenPath(socketPath)
	data, err := os.ReadFile(path)
	if err != nil {
		return Token{}, fmt.Errorf("socket credential: reading token file: %w", err)
	}
	text := strings.TrimSpace(string(data))
	token, err := ParseToken(text)
	if err != nil {
		return Token{}, fmt.Errorf("socket credential: invalid token file: %w", err)
	}
	return token, nil
}

// RemoveTokenFile removes a socket's sibling token file, ignoring absence. It
// takes the same token path lock as replacement and server cleanup.
func RemoveTokenFile(socketPath string) error {
	path := TokenPath(socketPath)
	return withTokenLock(path, func() error {
		err := os.Remove(path)
		if err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("socket credential: removing token file: %w", err)
		}
		return nil
	})
}

// ServerCredential owns one server's in-memory token and sibling token file.
type ServerCredential struct {
	path  string
	token Token
	valid bool
}

// NewServerCredential generates a fresh token and writes the sibling token
// file for socketPath. Each call rotates the token.
func NewServerCredential(socketPath string) (*ServerCredential, error) {
	if strings.TrimSpace(socketPath) == "" {
		return nil, errors.New("socket credential: empty socket path")
	}
	token, err := WriteTokenFile(socketPath)
	if err != nil {
		return nil, err
	}
	return &ServerCredential{
		path:  TokenPath(socketPath),
		token: token,
		valid: true,
	}, nil
}

// AuthenticateConn reads the client's first line, compares it against the
// server token in constant time, and reports whether the connection may run
// a handler. Missing, oversized, or wrong tokens are rejected without
// consuming any further bytes.
func (c *ServerCredential) AuthenticateConn(conn net.Conn) error {
	if c == nil || !c.valid || conn == nil {
		return ErrCredentialRejected
	}
	if err := conn.SetReadDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return fmt.Errorf("%w: deadline: %v", ErrCredentialRejected, err)
	}
	line, err := readTokenLine(conn)
	if err != nil {
		return ErrCredentialRejected
	}
	if subtle.ConstantTimeCompare([]byte(line), []byte(c.token.String())) != 1 {
		return ErrCredentialRejected
	}
	if err := conn.SetReadDeadline(time.Time{}); err != nil {
		return fmt.Errorf("%w: clearing deadline: %v", ErrCredentialRejected, err)
	}
	return nil
}

// Close removes the token file only if it still carries this server's token.
// The content check and deletion run under the token path lock, so a rotated
// token file owned by a newer server is never deleted by an older server.
func (c *ServerCredential) Close() error {
	if c == nil || c.path == "" {
		return nil
	}
	return withTokenLock(c.path, func() error {
		data, err := os.ReadFile(c.path)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return fmt.Errorf("socket credential: reading token file for cleanup: %w", err)
		}
		if strings.TrimSpace(string(data)) != c.token.String() {
			return nil
		}
		if err := os.Remove(c.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("socket credential: removing token file: %w", err)
		}
		return nil
	})
}

// AuthenticateClient reads the socket's sibling token file and presents the
// token as the first line of conn. Missing or malformed token files fail
// closed before anything is written.
func AuthenticateClient(conn net.Conn, socketPath string) error {
	if conn == nil {
		return errors.New("socket credential: nil connection")
	}
	token, err := ReadTokenFile(socketPath)
	if err != nil {
		return err
	}
	if err := conn.SetWriteDeadline(time.Now().Add(handshakeTimeout)); err != nil {
		return fmt.Errorf("socket credential: deadline: %w", err)
	}
	if _, err := conn.Write([]byte(token.String() + "\n")); err != nil {
		return fmt.Errorf("socket credential: presenting token: %w", err)
	}
	if err := conn.SetWriteDeadline(time.Time{}); err != nil {
		return fmt.Errorf("socket credential: clearing deadline: %w", err)
	}
	return nil
}

// readTokenLine reads one bounded newline-terminated line one byte at a time
// so it never reads ahead into the protocol payload that follows.
func readTokenLine(conn net.Conn) (string, error) {
	var buf [maxTokenLineBytes]byte
	n := 0
	var one [1]byte
	for {
		r, err := conn.Read(one[:])
		if r == 1 {
			if one[0] == '\n' {
				line := string(buf[:n])
				return strings.TrimSuffix(line, "\r"), nil
			}
			if n >= len(buf) {
				return "", ErrCredentialRejected
			}
			buf[n] = one[0]
			n++
		}
		if err != nil {
			return "", err
		}
	}
}
