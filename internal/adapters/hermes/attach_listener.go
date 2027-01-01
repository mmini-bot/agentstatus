package hermes

import (
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// attachListener is the bound shim-event endpoint: a Unix socket on Unix or a
// token-guarded loopback TCP listener on Windows.
type attachListener struct {
	ln         net.Listener
	transport  string
	address    string
	tokenFile  string
	credential *socketauth.ServerCredential
	socket     string
}

func (l *attachListener) close() {
	if l == nil {
		return
	}
	if l.ln != nil {
		_ = l.ln.Close()
	}
	if l.credential != nil {
		_ = l.credential.Close()
		l.credential = nil
	}
	if l.transport == "unix" && l.socket != "" {
		_ = os.Remove(l.socket)
	}
}

func startAttachListener(cfg *AttachConfig) (*attachListener, error) {
	transport := defaultAttachTransport()
	if cfg.testTransport != "" {
		transport = cfg.testTransport
	}
	switch transport {
	case "unix":
		return startUnixAttachListener(cfg)
	case "tcp":
		return startTCPAttachListener(cfg)
	default:
		return nil, fmt.Errorf("hermes attach: unsupported event transport %q", transport)
	}
}

func startUnixAttachListener(cfg *AttachConfig) (*attachListener, error) {
	if runtime.GOOS == "windows" {
		return nil, errors.New("hermes attach: Unix event sockets are not used on Windows")
	}
	if err := ensurePrivateDir(cfg.RuntimeDir); err != nil {
		return nil, fmt.Errorf("hermes attach: runtime directory: %w", err)
	}
	socketPath := AttachEventSocketPath(cfg.RuntimeDir, cfg.AgentID)
	if len(socketPath)+1 > attachSocketLimit() {
		return nil, fmt.Errorf("hermes attach: event socket path %q is too long", socketPath)
	}
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode()&os.ModeSymlink != 0 || info.Mode()&os.ModeSocket == 0 {
			return nil, fmt.Errorf("hermes attach: refusing to replace non-socket %s", socketPath)
		}
		conn, dialErr := net.DialTimeout("unix", socketPath, 150*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, fmt.Errorf("hermes attach: event socket %s is already in use", socketPath)
		}
		if err := os.Remove(socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, fmt.Errorf("hermes attach: removing stale socket: %w", err)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, fmt.Errorf("hermes attach: checking event socket: %w", err)
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		return nil, fmt.Errorf("hermes attach: listening on %s: %w", socketPath, err)
	}
	if err := os.Chmod(socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("hermes attach: securing event socket: %w", err)
	}
	if err := verifyAttachSocket(socketPath); err != nil {
		_ = ln.Close()
		_ = os.Remove(socketPath)
		return nil, fmt.Errorf("hermes attach: event socket verification: %w", err)
	}
	return &attachListener{
		ln:        ln,
		transport: "unix",
		address:   socketPath,
		socket:    socketPath,
	}, nil
}

// startTCPAttachListener binds a loopback TCP listener and rotates a fresh
// per-run 256-bit transport token file in the agent state directory.
func startTCPAttachListener(cfg *AttachConfig) (*attachListener, error) {
	if err := ensurePrivateDir(cfg.agentDir()); err != nil {
		return nil, fmt.Errorf("hermes attach: agent state directory: %w", err)
	}
	tokenBase := filepath.Join(cfg.agentDir(), "event")
	credential, err := socketauth.NewServerCredential(tokenBase)
	if err != nil {
		return nil, fmt.Errorf("hermes attach: creating event transport token: %w", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		_ = credential.Close()
		return nil, fmt.Errorf("hermes attach: listening on loopback tcp: %w", err)
	}
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok || addr.Port <= 0 {
		_ = ln.Close()
		_ = credential.Close()
		return nil, errors.New("hermes attach: TCP listener has no loopback address")
	}
	address := fmt.Sprintf("127.0.0.1:%d", addr.Port)
	if err := validateAttachTCPAddress(address); err != nil {
		_ = ln.Close()
		_ = credential.Close()
		return nil, fmt.Errorf("hermes attach: %w", err)
	}
	return &attachListener{
		ln:         ln,
		transport:  "tcp",
		address:    address,
		tokenFile:  socketauth.TokenPath(tokenBase),
		credential: credential,
	}, nil
}
