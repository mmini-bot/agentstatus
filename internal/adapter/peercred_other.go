//go:build !linux && !darwin

package adapter

import (
	"errors"
	"net"
)

// PeerCredentials fails closed on platforms without Unix peer credential
// support in this milestone.
func PeerCredentials(conn net.Conn) (Peer, error) {
	return Peer{}, errors.New("peer credentials are not supported on this platform")
}
