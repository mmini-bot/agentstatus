//go:build windows

package adapter

import (
	"errors"
	"net"
	"syscall"
)

// PeerCredentials fails closed on Windows. AF_UNIX sockets expose only the
// peer PID through WSAIoctl(SIO_AF_UNIX_GETPEERPID), and Windows provides no
// API that binds a process handle or token to the connecting socket. Reopening
// that numeric PID with OpenProcess can race with PID reuse and authenticate
// an unrelated process, so Windows peer identities are unverifiable and are
// rejected.
func PeerCredentials(conn net.Conn) (Peer, error) {
	_ = conn
	return Peer{}, errors.New("peer credentials: Windows AF_UNIX peer identity is unverifiable")
}

// SameUser reports whether p is the same Windows user as the current process
// by comparing user SIDs. It fails closed on any error.
func (p Peer) SameUser() bool {
	if p.UserSID == "" {
		return false
	}
	own, err := currentUserSID()
	if err != nil {
		return false
	}
	return p.UserSID == own
}

func currentUserSID() (string, error) {
	tok, err := syscall.OpenCurrentProcessToken()
	if err != nil {
		return "", err
	}
	defer tok.Close()
	return tokenUserSID(tok)
}

func tokenUserSID(tok syscall.Token) (string, error) {
	user, err := tok.GetTokenUser()
	if err != nil {
		return "", err
	}
	if user == nil || user.User.Sid == nil {
		return "", errors.New("empty user sid")
	}
	sid, err := user.User.Sid.String()
	if err != nil {
		return "", err
	}
	if sid == "" {
		return "", errors.New("empty user sid")
	}
	return sid, nil
}
