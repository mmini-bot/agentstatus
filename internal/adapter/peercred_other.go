//go:build !linux && !darwin && !windows

package adapter

import (
	"errors"
	"net"
)

// PeerCredentials fails closed on platforms without peer credential support.
func PeerCredentials(conn net.Conn) (Peer, error) {
	return Peer{}, errors.New("peer credentials are not supported on this platform")
}
