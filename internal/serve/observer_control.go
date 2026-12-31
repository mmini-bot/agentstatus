package serve

import (
	"bufio"
	"bytes"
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
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// observerControlServer is the optional owner-only second local socket beside
// the adapter socket. It accepts informational observer control messages and
// never changes agent liveness.
type observerControlServer struct {
	path       string
	agentID    string
	store      *endpoint.Store
	logger     *slog.Logger
	ln         *net.UnixListener
	credential *socketauth.ServerCredential
	done       chan struct{}
	closed     sync.Once
	closeErr   error

	peerCredentials func(net.Conn) (adapter.Peer, error)

	mu    sync.Mutex
	conns map[net.Conn]struct{}
	shut  bool
	wg    sync.WaitGroup
}

type observerControlMessage struct {
	Type          string          `json:"type"`
	Protocol      json.RawMessage `json:"protocol"`
	AgentID       string          `json:"agent_id"`
	ObserverID    string          `json:"observer_id"`
	Instance      string          `json:"instance"`
	State         string          `json:"state"`
	Generation    *int64          `json:"generation"`
	PID           *int            `json:"pid"`
	ShimConnected *bool           `json:"shim_connected"`
	LastShimSeq   *int64          `json:"last_shim_seq"`
	DroppedEvents *int64          `json:"dropped_events"`
	At            string          `json:"at"`
}

func prepareObserverControlDir(path string) error {
	dir := filepath.Dir(path)
	info, err := os.Lstat(dir)
	if errors.Is(err, os.ErrNotExist) {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(dir, 0o700); err != nil {
			return err
		}
		info, err = os.Lstat(dir)
	}
	if err != nil {
		return err
	}
	return validateOwnerOnlyDir(info)
}

func startObserverControlServer(path, agentID string, store *endpoint.Store, logger *slog.Logger, peerCredentials func(net.Conn) (adapter.Peer, error)) (*observerControlServer, error) {
	if strings.TrimSpace(path) == "" {
		return nil, errors.New("observer control socket: empty socket path")
	}
	if err := prepareObserverControlDir(path); err != nil {
		return nil, err
	}
	if info, err := os.Lstat(path); err == nil {
		if info.Mode()&os.ModeSocket == 0 {
			return nil, errors.New("observer control socket: existing path is not a socket")
		}
		if err := validateSocketOwner(info); err != nil {
			return nil, err
		}
		conn, dialErr := net.DialTimeout("unix", path, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return nil, errors.New("observer control socket: already in use")
		}
		switch {
		case isMissingSocketErr(dialErr):
			// The path disappeared concurrently; bind a fresh socket.
		case isConfirmedStaleSocketErr(dialErr):
			// Only a refused connection confirms a stale socket. A timeout or
			// other error is not proof of staleness and must not remove files.
			if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
				return nil, err
			}
		default:
			return nil, fmt.Errorf("observer control socket: cannot confirm existing socket is stale: %w", dialErr)
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if peerCredentials == nil {
		peerCredentials = adapter.PeerCredentials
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
				return nil, errors.Join(err, fmt.Errorf("observer control socket: removing socket credential: %w", cerr))
			}
		}
		return nil, err
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(path)
		if credential != nil {
			if cerr := credential.Close(); cerr != nil {
				return nil, errors.Join(err, fmt.Errorf("observer control socket: removing socket credential: %w", cerr))
			}
		}
		return nil, err
	}
	s := &observerControlServer{
		path:            path,
		agentID:         agentID,
		store:           store,
		logger:          logger,
		ln:              ln,
		credential:      credential,
		done:            make(chan struct{}),
		peerCredentials: peerCredentials,
		conns:           make(map[net.Conn]struct{}),
	}
	go s.acceptLoop()
	return s, nil
}

func (s *observerControlServer) acceptLoop() {
	defer close(s.done)
	for {
		conn, err := s.ln.AcceptUnix()
		if err != nil {
			return
		}
		if socketauth.Enabled() {
			if s.credential == nil || s.credential.AuthenticateConn(conn) != nil {
				_ = conn.Close()
				continue
			}
		} else {
			creds := s.peerCredentials
			if creds == nil {
				creds = adapter.PeerCredentials
			}
			peer, err := creds(conn)
			if err != nil || !peer.SameUser() {
				_ = conn.Close()
				continue
			}
		}
		s.mu.Lock()
		if s.shut {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.conns[conn] = struct{}{}
		s.wg.Add(1)
		s.mu.Unlock()
		go s.handle(conn)
	}
}

func (s *observerControlServer) handle(conn net.Conn) {
	defer func() {
		s.mu.Lock()
		delete(s.conns, conn)
		s.mu.Unlock()
		_ = conn.Close()
		s.wg.Done()
	}()
	reader := bufio.NewReaderSize(conn, 4096)
	var session *controlSession
	for {
		line, err := readObserverControlLine(reader)
		if err != nil {
			return
		}
		if len(line) == 0 {
			continue
		}
		s.applyLine(line, &session)
	}
}

func readObserverControlLine(r *bufio.Reader) ([]byte, error) {
	const limit = 64 * 1024
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > limit {
			return nil, errors.New("observer control line too long")
		}
		buf = append(buf, chunk...)
		if err == nil {
			buf = bytes.TrimRight(buf, "\r\n")
			return bytes.TrimSpace(buf), nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if err == io.EOF && len(buf) > 0 {
			return bytes.TrimSpace(buf), nil
		}
		return nil, err
	}
}

func parseControlProtocol(raw json.RawMessage) bool {
	if len(bytes.TrimSpace(raw)) == 0 {
		return false
	}
	var n int
	if err := json.Unmarshal(raw, &n); err == nil {
		return n == 1
	}
	var str string
	if err := json.Unmarshal(raw, &str); err == nil {
		str = strings.TrimSpace(str)
		return str == "1" || str == "v1"
	}
	return false
}

func parseControlTime(text string, now time.Time) (time.Time, bool) {
	if strings.TrimSpace(text) == "" {
		return now, true
	}
	t, err := time.Parse(time.RFC3339, text)
	if err != nil {
		return time.Time{}, false
	}
	return t, true
}

type controlSession struct {
	observerID string
	instance   string
}

var controlAllowedMembers = map[string]map[string]bool{
	"observer_hello": {
		"type": true, "protocol": true, "agent_id": true,
		"observer_id": true, "instance": true, "at": true,
	},
	"observer_status": {
		"type": true, "agent_id": true, "state": true, "generation": true,
		"pid": true, "shim_connected": true, "last_shim_seq": true,
		"dropped_events": true, "at": true,
	},
	"observer_bye": {
		"type": true, "agent_id": true, "at": true,
	},
}

func validObserverControlState(state string) bool {
	switch state {
	case "waiting", "attached", "shim_silent", "conflict":
		return true
	}
	return false
}

func decodeControlMessage(line []byte) (observerControlMessage, map[string]json.RawMessage, bool) {
	var msg observerControlMessage
	dec := json.NewDecoder(bytes.NewReader(line))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&msg); err != nil {
		return msg, nil, false
	}
	var extra any
	if err := dec.Decode(&extra); err != io.EOF {
		return msg, nil, false
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(line, &raw); err != nil || raw == nil {
		return msg, nil, false
	}
	return msg, raw, true
}

func (s *observerControlServer) applyLine(line []byte, session **controlSession) {
	msg, raw, ok := decodeControlMessage(line)
	if !ok {
		return
	}
	allowed, known := controlAllowedMembers[msg.Type]
	if !known {
		return
	}
	for member := range raw {
		if !allowed[member] {
			return
		}
	}
	now := s.store.Now()
	switch msg.Type {
	case "observer_hello":
		if !parseControlProtocol(msg.Protocol) || msg.AgentID != s.agentID || msg.ObserverID == "" || msg.Instance == "" {
			return
		}
		at, ok := parseControlTime(msg.At, now)
		if !ok {
			return
		}
		s.store.ObserverHello(msg.ObserverID, msg.Instance, at)
		*session = &controlSession{observerID: msg.ObserverID, instance: msg.Instance}
	case "observer_status":
		if *session == nil {
			return
		}
		if msg.AgentID != "" && msg.AgentID != s.agentID {
			return
		}
		if !validObserverControlState(msg.State) {
			return
		}
		if msg.Generation != nil && *msg.Generation < 0 {
			return
		}
		if msg.PID != nil && *msg.PID <= 0 {
			return
		}
		if msg.LastShimSeq != nil && *msg.LastShimSeq < 0 {
			return
		}
		if msg.DroppedEvents != nil && *msg.DroppedEvents < 0 {
			return
		}
		at, ok := parseControlTime(msg.At, now)
		if !ok {
			return
		}
		s.store.ObserverStatusBound((*session).observerID, (*session).instance, msg.Generation, msg.PID, msg.ShimConnected, at)
	case "observer_bye":
		if *session == nil {
			return
		}
		if msg.AgentID != "" && msg.AgentID != s.agentID {
			return
		}
		at, ok := parseControlTime(msg.At, now)
		if !ok {
			return
		}
		s.store.ObserverByeBound((*session).observerID, (*session).instance, at)
	}
}

func (s *observerControlServer) Close() error {
	if s == nil {
		return nil
	}
	s.closed.Do(func() {
		s.mu.Lock()
		s.shut = true
		conns := make([]net.Conn, 0, len(s.conns))
		for conn := range s.conns {
			conns = append(conns, conn)
		}
		s.mu.Unlock()
		_ = s.ln.Close()
		for _, conn := range conns {
			_ = conn.Close()
		}
		<-s.done
		s.wg.Wait()
		if err := os.Remove(s.path); err != nil && !errors.Is(err, os.ErrNotExist) {
			s.closeErr = fmt.Errorf("observer control socket: removing socket: %w", err)
		}
		if s.credential != nil {
			if err := s.credential.Close(); err != nil {
				s.closeErr = errors.Join(s.closeErr, fmt.Errorf("observer control socket: removing socket credential: %w", err))
			}
		}
	})
	return s.closeErr
}
