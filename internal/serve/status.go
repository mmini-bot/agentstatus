package serve

import (
	"bufio"
	"context"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
	"github.com/mmini-bot/agentstatus/internal/mcpserver"
	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// statusServer serves read-only snapshots over a private local Unix socket for
// `agentstatus serve --stdio --attach <agent-id>` and local operator tools
// such as the attach observer doctor. It never includes the sensitive block.
// On Unix when socket token auth is disabled, the handler accepts only
// same-user peers; roster-backed endpoints may serve that non-sensitive
// snapshot to the same user (doctor needs it), but keep watch and
// cross-user access refused. On Windows socket token auth is always enabled
// and the roster-backed snapshot refusal remains in the authenticated path.
type statusServer struct {
	path            string
	ln              *net.UnixListener
	credential      *socketauth.ServerCredential
	done            chan struct{}
	closed          sync.Once
	closeErr        error
	logger          *slog.Logger
	rosterBackend   bool
	peerCredentials func(net.Conn) (adapter.Peer, error)

	watchMu    sync.Mutex
	watchConns map[*net.UnixConn]struct{}
}

func startStatusServer(path string, store *endpoint.Store, logger *slog.Logger, rosterBackend bool) (*statusServer, error) {
	return startStatusServerWithPeerCredentials(path, store, logger, rosterBackend, nil)
}

func startStatusServerWithPeerCredentials(path string, store *endpoint.Store, logger *slog.Logger, rosterBackend bool, peerCredentials func(net.Conn) (adapter.Peer, error)) (*statusServer, error) {
	if peerCredentials == nil {
		peerCredentials = adapter.PeerCredentials
	}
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
	var credential *socketauth.ServerCredential
	if socketauth.Enabled() {
		var err error
		credential, err = socketauth.NewServerCredential(path)
		if err != nil {
			return nil, err
		}
	}
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: path, Net: "unix"})
	if err != nil {
		if credential != nil {
			if cerr := credential.Close(); cerr != nil {
				return nil, errors.Join(err, fmt.Errorf("status socket: removing socket credential: %w", cerr))
			}
		}
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		if credential != nil {
			if cerr := credential.Close(); cerr != nil {
				return nil, errors.Join(err, fmt.Errorf("status socket: removing socket credential: %w", cerr))
			}
		}
		return nil, err
	}
	s := &statusServer{
		path:            path,
		ln:              ln,
		credential:      credential,
		done:            make(chan struct{}),
		logger:          logger,
		rosterBackend:   rosterBackend,
		peerCredentials: peerCredentials,
		watchConns:      make(map[*net.UnixConn]struct{}),
	}
	go s.acceptLoop(store, credential)
	return s, nil
}

func (s *statusServer) acceptLoop(store *endpoint.Store, credential *socketauth.ServerCredential) {
	defer close(s.done)
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		if socketauth.Enabled() {
			if err := credential.AuthenticateConn(conn); err != nil {
				_ = conn.Close()
				continue
			}
		}
		go s.handle(conn, store)
	}
}

func (s *statusServer) handle(conn *net.UnixConn, store *endpoint.Store) {
	defer conn.Close()
	if !socketauth.Enabled() {
		// Unix status socket requests require a same-user peer credential on
		// every connection. Roster-backed endpoints serve only the non-sensitive
		// snapshot (sensitive is cleared below) to that same user; watch remains
		// refused for them so authenticated MCP attach stays the only watch path.
		peer, err := s.peerCredentials(conn)
		if err != nil || !peer.SameUser() {
			return
		}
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
	request := strings.TrimSpace(line)
	if socketauth.Enabled() {
		if request == "pid" {
			_, _ = fmt.Fprintf(conn, "%d\n", os.Getpid())
			return
		}
		if s.rosterBackend {
			return
		}
	}
	if request == "watch" {
		if !socketauth.Enabled() && s.rosterBackend {
			return
		}
		_ = conn.SetDeadline(time.Time{})
		s.handleWatch(conn, store)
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

type statusWatchLine struct {
	Version uint64   `json:"version"`
	Keys    []string `json:"keys"`
}

func watchLineFor(version uint64, keys [5][32]byte) statusWatchLine {
	encoded := make([]string, 4)
	for level := 1; level <= 4; level++ {
		encoded[level-1] = hex.EncodeToString(keys[level][:])
	}
	return statusWatchLine{Version: version, Keys: encoded}
}

func (s *statusServer) handleWatch(conn *net.UnixConn, store *endpoint.Store) {
	s.watchMu.Lock()
	s.watchConns[conn] = struct{}{}
	s.watchMu.Unlock()
	defer func() {
		s.watchMu.Lock()
		delete(s.watchConns, conn)
		s.watchMu.Unlock()
	}()
	closed := make(chan struct{})
	go func() {
		buf := make([]byte, 1)
		for {
			if _, err := conn.Read(buf); err != nil {
				close(closed)
				return
			}
		}
	}()
	var last uint64
	haveLast := false
	for {
		ch := store.ChangeNotify()
		v, keys := store.VersionAndKeys()
		if !haveLast || v != last {
			line := watchLineFor(v, keys)
			data, err := json.Marshal(line)
			if err != nil {
				return
			}
			_ = conn.SetWriteDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write(append(data, '\n')); err != nil {
				return
			}
			last = v
			haveLast = true
		}
		select {
		case <-ch:
		case <-closed:
			return
		case <-s.done:
			return
		}
	}
}

func (s *statusServer) Close() error {
	if s == nil {
		return nil
	}
	s.closed.Do(func() {
		_ = s.ln.Close()
		_ = os.Remove(s.path)
		s.watchMu.Lock()
		for conn := range s.watchConns {
			_ = conn.Close()
		}
		s.watchMu.Unlock()
		<-s.done
		if s.credential != nil {
			if err := s.credential.Close(); err != nil {
				s.closeErr = fmt.Errorf("status socket: removing socket credential: %w", err)
				if s.logger != nil {
					s.logger.Warn("status socket credential cleanup failed", "error", err)
				}
			}
		}
	})
	return s.closeErr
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

	watchMu  sync.Mutex
	version  uint64
	keys     [5][32]byte
	watchSet bool
	changed  chan struct{}
	ready    chan struct{}
	readyOne sync.Once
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

// checkSocket verifies that the socket path still refers to the bound
// endpoint instance. If no instance has been bound yet, it binds the current
// socket identity. Snapshot reads and watch connections share this check so
// neither can cross over to a replacement endpoint.
func (r *remoteStore) checkSocket() bool {
	r.mu.Lock()
	bound := r.bound
	r.mu.Unlock()
	info, err := os.Stat(r.socket)
	if err != nil {
		return false
	}
	if bound == nil {
		r.mu.Lock()
		if r.bound == nil {
			r.bound = info
		}
		bound = r.bound
		r.mu.Unlock()
	}
	// Inode numbers can be recycled quickly on Linux, so the modification time
	// is part of the identity as well: a replacement endpoint creates a new
	// socket file even if the filesystem reuses the old inode number.
	if !os.SameFile(bound, info) {
		return false
	}
	return info.ModTime().Equal(bound.ModTime())
}

func (r *remoteStore) waitWatchReady(ctx context.Context, timeout time.Duration) error {
	if r.ready == nil {
		return nil
	}
	timer := time.NewTimer(timeout)
	defer timer.Stop()
	select {
	case <-r.ready:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	case <-timer.C:
		return errors.New("timed out waiting for initial watch baseline")
	}
}

func (r *remoteStore) ChangeNotify() <-chan struct{} {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()
	if r.changed == nil {
		r.changed = make(chan struct{})
	}
	return r.changed
}

func (r *remoteStore) VersionAndKeys() (uint64, [5][32]byte) {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()
	return r.version, r.keys
}

func (r *remoteStore) applyWatch(version uint64, keys [5][32]byte) {
	r.watchMu.Lock()
	defer r.watchMu.Unlock()
	if r.watchSet && r.version == version && r.keys == keys {
		return
	}
	r.version = version
	r.keys = keys
	r.watchSet = true
	if r.changed == nil {
		r.changed = make(chan struct{})
	} else {
		close(r.changed)
		r.changed = make(chan struct{})
	}
	if r.ready != nil {
		r.readyOne.Do(func() { close(r.ready) })
	}
}

func (r *remoteStore) watchLoop(ctx context.Context) {
	for ctx.Err() == nil {
		if err := r.watchOnce(ctx); err != nil {
			select {
			case <-ctx.Done():
				return
			case <-time.After(100 * time.Millisecond):
			}
		}
	}
}

func (r *remoteStore) watchOnce(ctx context.Context) error {
	if !r.checkSocket() {
		return errors.New("status socket identity changed")
	}
	conn, err := net.DialTimeout("unix", r.socket, time.Second)
	if err != nil {
		return err
	}
	defer conn.Close()
	if socketauth.Enabled() {
		if err := socketauth.AuthenticateClient(conn, r.socket); err != nil {
			return err
		}
	}
	if !r.checkSocket() {
		return errors.New("status socket identity changed")
	}
	stop := make(chan struct{})
	defer close(stop)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-stop:
		}
	}()
	_ = conn.SetWriteDeadline(time.Now().Add(time.Second))
	if _, err := io.WriteString(conn, "watch\n"); err != nil {
		return err
	}
	_ = conn.SetWriteDeadline(time.Time{})
	reader := bufio.NewReaderSize(conn, 4096)
	for {
		line, err := reader.ReadBytes('\n')
		if len(line) > 0 {
			var wl statusWatchLine
			if json.Unmarshal(line, &wl) == nil && len(wl.Keys) == 4 {
				var keys [5][32]byte
				ok := true
				for i, s := range wl.Keys {
					raw, herr := hex.DecodeString(s)
					if herr != nil || len(raw) != 32 {
						ok = false
						break
					}
					copy(keys[i+1][:], raw)
				}
				if ok {
					r.applyWatch(wl.Version, keys)
				}
			}
		}
		if err != nil {
			if ctx.Err() != nil {
				return ctx.Err()
			}
			return err
		}
	}
}

func (r *remoteStore) Snapshot() endpoint.Snapshot {
	timeout := r.timeout
	if timeout <= 0 {
		timeout = time.Second
	}
	if !r.checkSocket() {
		return r.unknownSnapshot()
	}
	conn, err := net.DialTimeout("unix", r.socket, timeout)
	if err == nil {
		if socketauth.Enabled() {
			if err := socketauth.AuthenticateClient(conn, r.socket); err != nil {
				_ = conn.Close()
				return r.unknownSnapshot()
			}
		}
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
	if socketauth.Enabled() {
		if err := socketauth.AuthenticateClient(conn, layout.StatusSocket); err != nil {
			_ = conn.Close()
			return fmt.Errorf("attach %s: %w", agentID, err)
		}
	}
	_ = conn.Close()
	store := &remoteStore{agentID: agentID, socket: layout.StatusSocket, timeout: time.Second, ready: make(chan struct{})}
	store.bindSocket()
	watchCtx, cancelWatch := context.WithCancel(ctx)
	defer cancelWatch()
	go store.watchLoop(watchCtx)
	if err := store.waitWatchReady(ctx, 2*time.Second); err != nil {
		cancelWatch()
		return fmt.Errorf("attach %s: initial watch baseline: %w", agentID, err)
	}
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
