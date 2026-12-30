//go:build windows

package supervisor

import (
	"bufio"
	"io"
	"net"
	"strconv"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/socketauth"
)

// socketPeerPID asks the token-authenticated status socket for its own PID.
// On Windows kernel peer credentials cannot safely bind the socket to a
// process, so the token credential authenticates the connection and the
// server reports the PID of the process serving the socket.
func socketPeerPID(path string) (int, bool) {
	conn, err := net.DialTimeout("unix", path, 200*time.Millisecond)
	if err != nil {
		return 0, false
	}
	defer conn.Close()
	if err := socketauth.AuthenticateClient(conn, path); err != nil {
		return 0, false
	}
	_ = conn.SetDeadline(time.Now().Add(200 * time.Millisecond))
	if _, err := conn.Write([]byte("pid\n")); err != nil {
		return 0, false
	}
	line, err := bufio.NewReaderSize(io.LimitReader(conn, 64), 64).ReadBytes('\n')
	if err != nil && len(line) == 0 {
		return 0, false
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(line)))
	if err != nil || pid <= 0 {
		return 0, false
	}
	return pid, true
}
