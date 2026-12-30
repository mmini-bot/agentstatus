package hermes

import (
	"bufio"
	"errors"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

const maxShimEventLineBytes = 64 * 1024

var errShimLineTooLong = errors.New("shim event line exceeds limit")

type shimServer struct {
	sidecar    *Sidecar
	dir        string
	sock       string
	ln         *net.UnixListener
	credential *socketauth.ServerCredential

	mu         sync.Mutex
	closed     bool
	nextGen    uint64
	activeGen  uint64
	active     net.Conn
	conns      map[uint64]net.Conn
	wg         sync.WaitGroup
	acceptDone chan struct{}
}

func startShimServer(s *Sidecar) (*shimServer, error) {
	bases := []string{}
	if runtime.GOOS == "darwin" {
		bases = []string{"/tmp"}
	} else {
		bases = []string{os.TempDir(), "/tmp"}
	}
	var lastErr error
	for _, base := range bases {
		dir, err := socketauth.MkdirTempPrivate(base, "ash-")
		if err != nil {
			lastErr = err
			continue
		}
		sock := filepath.Join(dir, "events.sock")
		if len(sock) > 103 {
			_ = os.RemoveAll(dir)
			lastErr = errors.New("event socket path is too long")
			continue
		}
		var credential *socketauth.ServerCredential
		if socketauth.Enabled() {
			credential, err = socketauth.NewServerCredential(sock)
			if err != nil {
				_ = os.RemoveAll(dir)
				lastErr = err
				continue
			}
		}
		ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
		if err != nil {
			lastErr = err
			if credential != nil {
				if cerr := credential.Close(); cerr != nil {
					lastErr = errors.Join(err, fmt.Errorf("hermes event server: removing socket credential: %w", cerr))
				}
			}
			_ = os.RemoveAll(dir)
			continue
		}
		if err := os.Chmod(sock, 0o600); err != nil {
			_ = ln.Close()
			lastErr = err
			if credential != nil {
				if cerr := credential.Close(); cerr != nil {
					lastErr = errors.Join(err, fmt.Errorf("hermes event server: removing socket credential: %w", cerr))
				}
			}
			_ = os.RemoveAll(dir)
			continue
		}
		srv := &shimServer{
			sidecar:    s,
			dir:        dir,
			sock:       sock,
			ln:         ln,
			credential: credential,
			conns:      make(map[uint64]net.Conn),
			acceptDone: make(chan struct{}),
		}
		go srv.acceptLoop()
		return srv, nil
	}
	if lastErr == nil {
		lastErr = errors.New("no usable temporary directory")
	}
	return nil, lastErr
}

func (srv *shimServer) SocketPath() string { return srv.sock }

func (srv *shimServer) acceptLoop() {
	defer close(srv.acceptDone)
	for {
		conn, err := srv.ln.AcceptUnix()
		if err != nil {
			return
		}
		if socketauth.Enabled() {
			if err := srv.credential.AuthenticateConn(conn); err != nil {
				_ = conn.Close()
				continue
			}
		} else {
			peer, err := adapter.PeerCredentials(conn)
			if err != nil || !peer.SameUser() {
				_ = conn.Close()
				continue
			}
		}
		srv.mu.Lock()
		if srv.closed {
			srv.mu.Unlock()
			_ = conn.Close()
			return
		}
		srv.nextGen++
		gen := srv.nextGen
		old := srv.active
		srv.active = conn
		srv.activeGen = gen
		srv.conns[gen] = conn
		srv.wg.Add(1)
		srv.mu.Unlock()
		if old != nil {
			_ = old.Close()
		}
		srv.sidecar.onShimConnect()
		go srv.handleConn(conn, gen)
	}
}

func (srv *shimServer) handleConn(conn net.Conn, gen uint64) {
	defer func() {
		srv.mu.Lock()
		delete(srv.conns, gen)
		active := srv.activeGen == gen
		if active {
			srv.active = nil
			srv.activeGen = 0
		}
		closed := srv.closed
		srv.mu.Unlock()
		_ = conn.Close()
		if active && !closed {
			srv.sidecar.onShimDisconnect()
		}
		srv.wg.Done()
	}()
	reader := bufio.NewReaderSize(conn, 4096)
	for {
		line, err := readShimLine(reader, maxShimEventLineBytes)
		if err != nil {
			if errors.Is(err, errShimLineTooLong) {
				srv.sidecar.recordMalformedLine()
				return
			}
			return
		}
		srv.sidecar.ingestLine(line, time.Now())
	}
}

func readShimLine(r *bufio.Reader, limit int) ([]byte, error) {
	var buf []byte
	for {
		chunk, err := r.ReadSlice('\n')
		if len(buf)+len(chunk) > limit {
			return nil, errShimLineTooLong
		}
		buf = append(buf, chunk...)
		if err == nil {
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
		if len(buf) > 0 {
			return buf, nil
		}
		return nil, err
	}
}

func (srv *shimServer) Close() error {
	srv.mu.Lock()
	if srv.closed {
		srv.mu.Unlock()
		return nil
	}
	srv.closed = true
	ln := srv.ln
	conns := make([]net.Conn, 0, len(srv.conns)+1)
	for _, c := range srv.conns {
		conns = append(conns, c)
	}
	if srv.active != nil {
		conns = append(conns, srv.active)
	}
	srv.mu.Unlock()
	if ln != nil {
		_ = ln.Close()
	}
	for _, c := range conns {
		_ = c.Close()
	}
	<-srv.acceptDone
	srv.wg.Wait()
	var err error
	if srv.credential != nil {
		if cerr := srv.credential.Close(); cerr != nil {
			err = fmt.Errorf("hermes event server: removing socket credential: %w", cerr)
		}
	}
	if srv.dir != "" {
		if rerr := os.RemoveAll(srv.dir); rerr != nil && err == nil {
			err = fmt.Errorf("hermes event server: removing temporary directory: %w", rerr)
		}
	}
	return err
}

func (s *Sidecar) recordMalformedLine() {
	s.mu.Lock()
	s.stats.MalformedLines++
	s.mu.Unlock()
}
