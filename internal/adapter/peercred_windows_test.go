//go:build windows

package adapter

import (
	"net"
	"path/filepath"
	"testing"
)

func TestWindowsPeerCredentialsFailsClosed(t *testing.T) {
	own, err := currentUserSID()
	if err != nil {
		t.Fatalf("currentUserSID: %v", err)
	}
	if own == "" {
		t.Fatal("empty current user SID")
	}
	if (Peer{}).SameUser() {
		t.Fatal("peer without a user SID must not be same user")
	}
	if !(Peer{UserSID: own}).SameUser() {
		t.Fatal("peer with current user SID should be same user")
	}

	dir := t.TempDir()
	sock := filepath.Join(dir, "peer.sock")
	ln, err := net.ListenUnix("unix", &net.UnixAddr{Name: sock, Net: "unix"})
	if err != nil {
		t.Fatalf("ListenUnix: %v", err)
	}
	defer ln.Close()
	client, err := net.Dial("unix", sock)
	if err != nil {
		t.Fatalf("Dial unix: %v", err)
	}
	defer client.Close()
	conn, err := ln.AcceptUnix()
	if err != nil {
		t.Fatalf("AcceptUnix: %v", err)
	}
	defer conn.Close()
	peer, err := PeerCredentials(conn)
	if err == nil {
		t.Fatal("PeerCredentials must fail closed on Windows")
	}
	if peer.PID != 0 || peer.UID != 0 || peer.GID != 0 || peer.UserSID != "" {
		t.Errorf("PeerCredentials returned unverifiable peer %+v, want zero value", peer)
	}
	if peer.SameUser() {
		t.Error("unverifiable peer must not be treated as the same user")
	}
}
