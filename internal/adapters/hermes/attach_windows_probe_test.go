//go:build windows

package hermes

import (
	"net"
	"syscall"
	"testing"
	"time"
)

func TestWindowsConnectionStillOpenProbe(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer ln.Close()
	client, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatal(err)
	}
	defer client.Close()
	server, err := ln.Accept()
	if err != nil {
		t.Fatal(err)
	}
	defer server.Close()

	if !connectionStillOpen(server) {
		t.Fatal("idle healthy connection reported closed")
	}
	if _, err := client.Write([]byte("x")); err != nil {
		t.Fatal(err)
	}
	if !connectionStillOpen(server) {
		t.Fatal("healthy connection with pending data reported closed")
	}
	_ = server.SetReadDeadline(time.Now().Add(2 * time.Second))
	var one [1]byte
	if _, err := server.Read(one[:]); err != nil {
		t.Fatal(err)
	}
	_ = server.SetReadDeadline(time.Time{})
	_ = client.Close()
	deadline := time.Now().Add(2 * time.Second)
	for connectionStillOpen(server) {
		if time.Now().After(deadline) {
			t.Fatal("closed peer connection still reported open")
		}
		time.Sleep(10 * time.Millisecond)
	}

	// The probe is an injectable seam used by connectionStillOpen.
	old := connectionProbe
	t.Cleanup(func() { connectionProbe = old })
	connectionProbe = func(fd syscall.Handle) bool { return true }
	if !connectionStillOpen(server) {
		t.Fatal("injected open probe was not used")
	}
	connectionProbe = func(fd syscall.Handle) bool { return false }
	if connectionStillOpen(server) {
		t.Fatal("injected closed probe was not used")
	}
}
