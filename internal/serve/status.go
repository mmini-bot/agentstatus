package serve

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
)

// statusServer serves read-only snapshots over a private local Unix socket for
// `agentstatus serve --stdio --attach <agent-id>`. It never includes the
// sensitive block.
type statusServer struct {
	path          string
	ln            *net.UnixListener
	done          chan struct{}
	closed        sync.Once
	logger        *slog.Logger
	rosterBackend bool
}

func startStatusServer(path string, store *endpoint.Store, logger *slog.Logger, rosterBackend bool) (*statusServer, error) {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return nil, err
	}
	if _, err := os.Lstat(path); err == nil {
		conn, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, errors.New("status socket: already in use")
		}
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			return nil, err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		return nil, err
	}
	s := &statusServer{path: path, ln: ln, done: make(chan struct{}), logger: logger, rosterBackend: rosterBackend}
	go s.acceptLoop(store)
	return s, nil
}

func (s *statusServer) acceptLoop(store *endpoint.Store) {
	defer close(s.done)
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		go s.handle(conn, store)
	}
}

func (s *statusServer) handle(conn *net.UnixConn, store *endpoint.Store) {
	defer conn.Close()
	// Roster-backed endpoints never serve unauthenticated snapshots over the
	// local status socket. Check on every connection so a restart cannot
	// expose snapshots to an attachment from a previous static endpoint.
	if s.rosterBackend {
		return
	}
	peer, err := adapter.PeerCredentials(conn)
	if err != nil || peer.UID != os.Getuid() {
		return
	}
	_ = conn.SetDeadline(time.Now().Add(2 * time.Second))
	// Bound the read before allocating so a hostile peer cannot make the
	// endpoint allocate an unbounded request line.
	limited := io.LimitReader(conn, maxStatusRequestLine+1)
	reader := bufio.NewReaderSize(limited, maxStatusRequestLine+1)
	line, err := reader.ReadString('\n')
	if err != nil && len(line) == 0 {
		return
	}
	if len(line) > maxStatusRequestLine {
		return
	}
	snap := store.Snapshot()
	snap.Sensitive = nil
	data, err := json.Marshal(snap)
	if err != nil {
		return
	}
	_, _ = conn.Write(append(data, '\n'))
}

func (s *statusServer) Close() {
	if s == nil {
		return
	}
	s.closed.Do(func() {
		_ = s.ln.Close()
		_ = os.Remove(s.path)
		<-s.done
	})
}

const (
	maxStatusRequestLine = 1024
	maxStatusReplyBytes  = 256 * 1024
)

type remoteStore struct {
	agentID string
	socket  string
	timeout time.Duration

	mu    sync.Mutex
	bound os.FileInfo
}

func (r *remoteStore) unknownSnapshot() endpoint.Snapshot {
	return endpoint.Snapshot{
		Schema:  endpoint.SchemaVersion,
		AgentID: r.agentID,
		Level:   "",
		Availability: endpoint.Availability{
			Effective: endpoint.StateUnknown,
			Since:     endpoint.FormatTime(time.Now()),
			Process:   endpoint.ProcessUnknown,
		},
		Withheld: []string{},
	}
}

func (r *remoteStore) bindSocket() {
	info, err := os.Stat(r.socket)
	if err != nil {
		return
	}
	r.mu.Lock()
	if r.bound == nil {
		r.bound = info
	}
	r.mu.Unlock()
}

func (r *remoteStore) Snapshot() endpoint.Snapshot {
	timeout := r.timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	r.mu.Lock()
	bound := r.bound
	r.mu.Unlock()
	if bound != nil {
		info, err := os.Stat(r.socket)
		if err != nil || !os.SameFile(bound, info) {
			return r.unknownSnapshot()
		}
	}
	conn, err := net.DialTimeout("unix", r.socket, timeout)
	if err == nil {
		defer conn.Close()
		_ = conn.SetDeadline(time.Now().Add(timeout))
		_, werr := io.WriteString(conn, "snapshot\n")
		if werr == nil {
			limited := io.LimitReader(conn, maxStatusReplyBytes+1)
			reader := bufio.NewReaderSize(limited, 4096)
			line, rerr := reader.ReadBytes('\n')
			if (rerr == nil || len(line) > 0) && len(line) <= maxStatusReplyBytes {
				var snap endpoint.Snapshot
				if json.Unmarshal(line, &snap) == nil {
					snap.Sensitive = nil
					if snap.Withheld == nil {
						snap.Withheld = []string{}
					}
					if bound == nil {
						r.bindSocket()
					}
					return snap
				}
			}
		}
	}
	// An unreachable endpoint is unknown, never available.
	return r.unknownSnapshot()
}

// RunStdioAttach serves MCP over stdio using a running endpoint's local status
// socket. It is read-only and never grants level 4 in M2.
func RunStdioAttach(ctx context.Context, agentID, runtimeDir string, level policy.Level, logger *slog.Logger) error {
	if err := ValidateAgentID(agentID); err != nil {
		return err
	}
	if runtimeDir == "" {
		runtimeDir = DefaultRuntimeDir()
	}
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	if !level.Valid() || level > policy.LevelRuntime {
		if level > policy.LevelRuntime {
			level = policy.LevelRuntime
		} else {
			level = policy.LevelNone
		}
	}
	layout := LayoutFor(runtimeDir, agentID)
	if _, err := os.Stat(rosterMarkerPath(layout)); err == nil {
		return fmt.Errorf("attach %s: roster-backed endpoint requires authenticated access", agentID)
	}
	if data, err := os.ReadFile(layout.ConfigFile); err == nil {
		var cfg Config
		if json.Unmarshal(data, &cfg) == nil && cfg.IsRosterBackend() {
			return fmt.Errorf("attach %s: roster-backed endpoint requires authenticated access", agentID)
		}
	}
	conn, err := net.DialTimeout("unix", layout.StatusSocket, time.Second)
	if err != nil {
		return fmt.Errorf("attach %s: %w", agentID, err)
	}
	_ = conn.Close()
	store := &remoteStore{agentID: agentID, socket: layout.StatusSocket, timeout: time.Second}
	store.bindSocket()
	svc, err := mcpserver.New(mcpserver.Config{
		AgentID:    agentID,
		Store:      store,
		Policy:     nil,
		Logger:     logger,
		StdioLevel: level,
		MaxLevel:   policy.LevelRuntime,
	})
	if err != nil {
		return err
	}
	defer svc.Close()
	return svc.ServeStdio(ctx)
}
