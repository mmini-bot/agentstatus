package adapter

import (
	"bufio"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"os"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// MessageSink receives validated adapter messages and connection events.
// Implementations must be safe for sequential calls from the server.
type MessageSink interface {
	OnAdapterHello(peer Peer, msg *Hello, at time.Time) error
	OnAdapterHeartbeat(peer Peer, msg *Heartbeat, at time.Time) error
	OnAdapterProgress(peer Peer, msg *Progress, at time.Time) error
	OnAdapterRuntime(peer Peer, msg *Runtime, at time.Time) error
	OnAdapterSummary(peer Peer, msg *Summary, at time.Time) error
	OnAdapterWorkItems(peer Peer, msg *WorkItems, at time.Time) error
	OnAdapterOperator(peer Peer, msg *Operator, at time.Time) error
	OnAdapterDisconnect(peer Peer)
}

type connState struct {
	id         uint64
	conn       net.Conn
	peer       Peer
	helloDone  bool
	superseded bool
}

// Server listens on an adapter Unix domain socket, verifies peer credentials,
// validates the line-delimited JSON protocol, and dispatches to a sink.
type Server struct {
	socketPath string
	sink       MessageSink
	logger     *slog.Logger
	now        func() time.Time
	// peerCredentials is overridable in tests; it defaults to PeerCredentials.
	peerCredentials func(net.Conn) (Peer, error)

	mu         sync.Mutex
	ln         *net.UnixListener
	credential *socketauth.ServerCredential
	active     *connState
	nextGen    uint64
	conns      map[uint64]net.Conn
	closed     bool
	acceptDone chan struct{}

	// dispatchMu serializes connection replacement with sink message
	// application so a superseded handler cannot deliver buffered messages.
	dispatchMu sync.Mutex
	connWG     sync.WaitGroup
}

// ErrLineTooLong reports an adapter message that exceeded the line limit.
var ErrLineTooLong = errors.New("adapter message exceeds line limit")

// NewServer creates an adapter socket server. Start must be called to bind.
func NewServer(socketPath string, sink MessageSink, logger *slog.Logger) *Server {
	if logger == nil {
		logger = slog.New(slog.NewTextHandler(io.Discard, nil))
	}
	return &Server{
		socketPath:      socketPath,
		sink:            sink,
		logger:          logger,
		now:             time.Now,
		peerCredentials: PeerCredentials,
		conns:           make(map[uint64]net.Conn),
	}
}

// Start creates the private runtime directory as needed, binds the Unix socket
// with mode 0600, and begins accepting connections.
func (s *Server) Start() error {
	if s.socketPath == "" {
		return errors.New("adapter server: empty socket path")
	}
	if s.sink == nil {
		return errors.New("adapter server: nil sink")
	}
	parent := dirOf(s.socketPath)
	_, statErr := os.Stat(parent)
	existed := statErr == nil
	if statErr != nil && !errors.Is(statErr, os.ErrNotExist) {
		return statErr
	}
	if !existed {
		if err := os.MkdirAll(parent, 0o700); err != nil {
			return err
		}
		if err := os.Chmod(parent, 0o700); err != nil {
			return err
		}
	}
	if _, err := os.Lstat(s.socketPath); err == nil {
		// Never remove a socket that an existing endpoint is actively serving.
		conn, dialErr := net.DialTimeout("unix", s.socketPath, 100*time.Millisecond)
		if dialErr == nil {
			_ = conn.Close()
			return errors.New("adapter socket: already in use")
		}
		if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	var credential *socketauth.ServerCredential
	if socketauth.Enabled() {
		var err error
		credential, err = socketauth.NewServerCredential(s.socketPath)
		if err != nil {
			return err
		}
	}
	addr := &net.UnixAddr{Name: s.socketPath, Net: "unix"}
	ln, err := net.ListenUnix("unix", addr)
	if err != nil {
		if credential != nil {
			if cerr := credential.Close(); cerr != nil {
				return errors.Join(err, fmt.Errorf("adapter server: removing socket credential: %w", cerr))
			}
		}
		return err
	}
	if err := os.Chmod(s.socketPath, 0o600); err != nil {
		_ = ln.Close()
		_ = os.Remove(s.socketPath)
		if credential != nil {
			if cerr := credential.Close(); cerr != nil {
				return errors.Join(err, fmt.Errorf("adapter server: removing socket credential: %w", cerr))
			}
		}
		return err
	}
	s.mu.Lock()
	s.ln = ln
	s.credential = credential
	s.acceptDone = make(chan struct{})
	s.mu.Unlock()
	go s.acceptLoop(ln, credential)
	return nil
}

// Close stops accepting connections, closes all open connections, waits for
// handlers to finish, and removes the socket file.
func (s *Server) Close() error {
	s.mu.Lock()
	if s.closed {
		s.mu.Unlock()
		return nil
	}
	s.closed = true
	ln := s.ln
	credential := s.credential
	s.credential = nil
	done := s.acceptDone
	conns := make([]net.Conn, 0, len(s.conns)+1)
	for _, c := range s.conns {
		conns = append(conns, c)
	}
	if s.active != nil {
		conns = append(conns, s.active.conn)
	}
	s.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	if done != nil {
		<-done
	}
	s.connWG.Wait()
	var closeErr error
	if s.socketPath != "" {
		if err := os.Remove(s.socketPath); err != nil && !errors.Is(err, os.ErrNotExist) {
			closeErr = fmt.Errorf("adapter server: removing socket: %w", err)
		}
	}
	if credential != nil {
		if err := credential.Close(); err != nil {
			closeErr = errors.Join(closeErr, fmt.Errorf("adapter server: removing socket credential: %w", err))
		}
	}
	return closeErr
}

// SocketPath returns the configured socket path.
func (s *Server) SocketPath() string { return s.socketPath }

func (s *Server) acceptLoop(ln *net.UnixListener, credential *socketauth.ServerCredential) {
	defer close(s.acceptDone)
	for {
		conn, err := ln.AcceptUnix()
		if err != nil {
			s.mu.Lock()
			closed := s.closed
			s.mu.Unlock()
			if closed || errors.Is(err, net.ErrClosed) {
				return
			}
			s.logger.Warn("adapter socket accept failed", "error", err)
			continue
		}
		var peer Peer
		if socketauth.Enabled() {
			if err := credential.AuthenticateConn(conn); err != nil {
				s.logger.Warn("adapter socket credential rejected; closing connection", "error", err)
				_ = conn.Close()
				continue
			}
		} else {
			credentials := s.peerCredentials
			if credentials == nil {
				credentials = PeerCredentials
			}
			var err error
			peer, err = credentials(conn)
			if err != nil {
				s.logger.Warn("adapter peer credentials unavailable; closing connection", "error", err)
				_ = conn.Close()
				continue
			}
			if !peer.SameUser() {
				s.logger.Warn("adapter peer uid mismatch; closing connection", "peer_uid", peer.UID, "uid", os.Getuid(), "peer_pid", peer.PID)
				_ = conn.Close()
				continue
			}
		}
		s.mu.Lock()
		if s.closed {
			s.mu.Unlock()
			_ = conn.Close()
			return
		}
		s.nextGen++
		gen := s.nextGen
		s.conns[gen] = conn
		s.connWG.Add(1)
		s.mu.Unlock()
		peer.Generation = gen
		go s.handleConn(conn, peer, gen)
	}
}

func (s *Server) isClosed() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.closed
}

func (s *Server) handleConn(conn net.Conn, peer Peer, gen uint64) {
	cleanupDone := false
	defer func() {
		if !cleanupDone {
			s.finishConn(conn, peer, gen, false)
		}
		s.connWG.Done()
	}()
	reader := bufio.NewReaderSize(conn, 4096)
	writer := bufio.NewWriter(conn)
	helloDone := false
	declared := map[string]bool{}

	writeReply := func(r Reply) error {
		data, err := json.Marshal(r)
		if err != nil {
			return err
		}
		if _, err := writer.Write(append(data, '\n')); err != nil {
			return err
		}
		return writer.Flush()
	}

loop:
	for {
		line, err := readLineLimited(reader, MaxLineBytes)
		if err != nil {
			if errors.Is(err, ErrLineTooLong) {
				_ = writeReply(Reply{Rejected: []string{"message"}, Reason: "message exceeds line limit"})
				break
			}
			if !errors.Is(err, io.EOF) && !errors.Is(err, net.ErrClosed) {
				s.logger.Debug("adapter read ended", "peer_pid", peer.PID, "error", err)
			}
			break
		}
		if len(line) == 0 {
			continue
		}
		msg, reject := DecodeMessage(line, helloDone, declared)
		if reject != nil {
			if err := writeReply(*reject); err != nil {
				break
			}
			continue
		}
		if hello, ok := msg.(*Hello); ok {
			s.dispatchMu.Lock()
			if s.isClosed() {
				s.dispatchMu.Unlock()
				break loop
			}
			at := s.now()
			var herr error
			if s.sink != nil {
				herr = s.sink.OnAdapterHello(peer, hello, at)
			}
			if herr != nil {
				s.dispatchMu.Unlock()
				var reject *RejectError
				if errors.As(herr, &reject) {
					_ = writeReply(Reply{Rejected: reject.Rejected, Reason: reject.Reason})
				} else {
					_ = writeReply(Reply{Rejected: []string{"hello"}, Reason: herr.Error()})
				}
				continue
			}
			s.mu.Lock()
			old := s.active
			if old != nil {
				old.superseded = true
			}
			s.active = &connState{id: gen, conn: conn, peer: peer, helloDone: true}
			s.mu.Unlock()
			if old != nil {
				_ = old.conn.Close()
				if old.helloDone && s.sink != nil {
					s.sink.OnAdapterDisconnect(old.peer)
				}
			}
			s.dispatchMu.Unlock()
			helloDone = true
			for _, sig := range hello.Signals {
				declared[sig] = true
			}
			if err := writeReply(Reply{OK: true}); err != nil {
				break
			}
			continue
		}
		at := s.now()
		var herr error
		s.dispatchMu.Lock()
		s.mu.Lock()
		active := s.active
		isActive := active != nil && active.id == gen && !active.superseded
		closed := s.closed
		s.mu.Unlock()
		if closed {
			s.dispatchMu.Unlock()
			break loop
		}
		if !isActive {
			// Superseded handler: discard buffered messages without applying
			// them and stop reading this connection.
			s.dispatchMu.Unlock()
			break loop
		}
		if s.sink != nil {
			switch m := msg.(type) {
			case *Heartbeat:
				herr = s.sink.OnAdapterHeartbeat(peer, m, at)
			case *Progress:
				herr = s.sink.OnAdapterProgress(peer, m, at)
			case *Runtime:
				herr = s.sink.OnAdapterRuntime(peer, m, at)
			case *Summary:
				herr = s.sink.OnAdapterSummary(peer, m, at)
			case *WorkItems:
				herr = s.sink.OnAdapterWorkItems(peer, m, at)
			case *Operator:
				herr = s.sink.OnAdapterOperator(peer, m, at)
			}
		}
		s.dispatchMu.Unlock()
		if herr != nil {
			var rej *RejectError
			if errors.As(herr, &rej) {
				if err := writeReply(Reply{Rejected: rej.Rejected, Reason: rej.Reason}); err != nil {
					break
				}
			} else if err := writeReply(Reply{Reason: herr.Error()}); err != nil {
				break
			}
			continue
		}
		if err := writeReply(Reply{OK: true}); err != nil {
			break
		}
	}
	// Loop finished; run the final active-connection cleanup while still
	// holding dispatchMu so replacement cannot interleave.
	cleanupDone = true
	s.finishConn(conn, peer, gen, helloDone)
}

func (s *Server) finishConn(conn net.Conn, peer Peer, gen uint64, helloDone bool) {
	s.dispatchMu.Lock()
	s.mu.Lock()
	active := s.active
	wasActive := active != nil && active.id == gen
	if wasActive {
		s.active = nil
	}
	closed := s.closed
	delete(s.conns, gen)
	s.mu.Unlock()
	if wasActive && helloDone && !closed && s.sink != nil {
		s.sink.OnAdapterDisconnect(peer)
	}
	s.dispatchMu.Unlock()
	_ = conn.Close()
}

// readLineLimited reads one newline-terminated line without allocating more
// than limit bytes. Oversized lines are drained only up to a bounded amount
// and reported as ErrLineTooLong.
func readLineLimited(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	tooLong := false
	drained := 0
	const maxDrain = 64 * 1024
	for {
		chunk, err := r.ReadSlice('\n')
		if !tooLong {
			if len(buf)+len(chunk) > limit {
				tooLong = true
				buf = nil
			} else {
				buf = append(buf, chunk...)
			}
		}
		if tooLong {
			drained += len(chunk)
			if drained > limit+maxDrain {
				return nil, ErrLineTooLong
			}
		}
		if err == nil {
			if tooLong {
				return nil, ErrLineTooLong
			}
			if n := len(buf); n > 0 && buf[n-1] == '\n' {
				buf = buf[:n-1]
			}
			if n := len(buf); n > 0 && buf[n-1] == '\r' {
				buf = buf[:n-1]
			}
			return buf, nil
		}
		if errors.Is(err, bufio.ErrBufferFull) {
			continue
		}
		if tooLong {
			return nil, ErrLineTooLong
		}
		if len(buf) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

// dirOf is a small filepath.Dir alias kept local to avoid extra imports in
// callers that only need the directory of a socket path.
func dirOf(path string) string {
	for i := len(path) - 1; i >= 0; i-- {
		if path[i] == '/' || path[i] == '\\' {
			if i == 0 {
				return path[:1]
			}
			return path[:i]
		}
	}
	return "."
}
