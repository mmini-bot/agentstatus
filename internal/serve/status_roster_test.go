package serve

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
	"github.com/mmini-bot/agentstatus/internal/endpoint"
)

func requireClosedWithoutData(t *testing.T, conn net.Conn, what string) {
	t.Helper()
	var buf [64]byte
	n, err := conn.Read(buf[:])
	if n > 0 {
		t.Fatalf("%s returned %d bytes: %q", what, n, buf[:n])
	}
	if err == nil {
		t.Fatalf("%s read returned no data and no error; want EOF or connection reset", what)
	}
	if !errors.Is(err, io.EOF) && !errors.Is(err, syscall.ECONNRESET) {
		t.Fatalf("%s read error = %v, want EOF or connection reset", what, err)
	}
}

func readLocalStatus(t *testing.T, socket string) (map[string]any, error) {
	t.Helper()
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		return nil, err
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(time.Second))
	if _, err := conn.Write([]byte("\n")); err != nil {
		return nil, err
	}
	var snap map[string]any
	err = json.NewDecoder(conn).Decode(&snap)
	return snap, err
}

func startTestStatusServer(t *testing.T, rosterBackend bool, peerCredentials ...func(net.Conn) (adapter.Peer, error)) (string, *endpoint.Store) {
	t.Helper()
	dir := shortRuntimeDir(t)
	socket := filepath.Join(dir, "status.sock")
	store := endpoint.NewStore(endpoint.Config{AgentID: "agent-status-roster", Now: time.Now})
	store.SetConversationSummary("LOCAL_STATUS_SECRET")
	var peers func(net.Conn) (adapter.Peer, error)
	if len(peerCredentials) > 0 {
		peers = peerCredentials[0]
	}
	s, err := startStatusServerWithPeerCredentials(socket, store, nil, rosterBackend, peers)
	if err != nil {
		t.Fatalf("startStatusServer: %v", err)
	}
	t.Cleanup(func() { _ = s.Close() })
	return socket, store
}

func TestStatusSocketSameUserRosterSnapshotAllowed(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer-credential status socket test")
	}
	socket, store := startTestStatusServer(t, true)
	if store.Snapshot().Sensitive == nil {
		t.Fatal("fixture did not populate sensitive block")
	}
	snap, err := readLocalStatus(t, socket)
	if err != nil {
		t.Fatalf("same-user roster status snapshot refused: %v", err)
	}
	if snap["agent_id"] != "agent-status-roster" {
		t.Fatalf("snapshot agent_id = %v", snap["agent_id"])
	}
	if _, ok := snap["sensitive"]; ok {
		t.Fatalf("local roster status snapshot included sensitive block: %v", snap)
	}
	raw, _ := json.Marshal(snap)
	if strings.Contains(string(raw), "LOCAL_STATUS_SECRET") {
		t.Fatalf("local roster status snapshot leaked sensitive content: %s", raw)
	}

	// Watch remains an authenticated-only path for roster-backed endpoints.
	conn, err := net.DialTimeout("unix", socket, time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(300 * time.Millisecond))
	if _, err := conn.Write([]byte("watch\n")); err != nil {
		t.Fatal(err)
	}
	requireClosedWithoutData(t, conn, "roster status socket unauthenticated watch")
}

func TestStatusSocketCrossUserRefused(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer-credential status socket test")
	}
	for _, rosterBackend := range []bool{false, true} {
		name := "static"
		if rosterBackend {
			name = "roster"
		}
		t.Run(name, func(t *testing.T) {
			socket, _ := startTestStatusServer(t, rosterBackend, func(net.Conn) (adapter.Peer, error) {
				return adapter.Peer{UID: os.Getuid() + 1}, nil
			})
			conn, err := net.DialTimeout("unix", socket, time.Second)
			if err != nil {
				t.Fatal(err)
			}
			defer conn.Close()
			_ = conn.SetDeadline(time.Now().Add(400 * time.Millisecond))
			// The server may close before the write completes, so a broken
			// pipe is fine; the read below still requires a clean close.
			_, _ = conn.Write([]byte("\n"))
			requireClosedWithoutData(t, conn, "cross-user status request")
		})
	}
}

func TestStatusSocketNonRosterSameUserUnchanged(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("Unix peer-credential status socket test")
	}
	socket, _ := startTestStatusServer(t, false)
	snap, err := readLocalStatus(t, socket)
	if err != nil {
		t.Fatalf("same-user non-roster status snapshot refused: %v", err)
	}
	if snap["agent_id"] != "agent-status-roster" {
		t.Fatalf("snapshot agent_id = %v", snap["agent_id"])
	}
	if _, ok := snap["sensitive"]; ok {
		t.Fatalf("non-roster status snapshot included sensitive block: %v", snap)
	}
}
