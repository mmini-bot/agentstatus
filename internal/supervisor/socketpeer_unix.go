//go:build !windows

package supervisor

import (
	"net"
	"time"

	"github.com/mmini-bot/agentstatus/internal/adapter"
)

func socketPeerPID(path string) (int, bool) {
	conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	peer, err := adapter.PeerCredentials(conn)
	if err != nil || !peer.SameUser() || peer.PID <= 0 {
		return 0, false
	}
	return peer.PID, true
}
