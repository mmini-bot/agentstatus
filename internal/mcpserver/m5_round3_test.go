//go:build !windows

package mcpserver

import (
	"bufio"
	"bytes"
	"fmt"
	"os"
	"os/exec"
	"strings"
	"syscall"
	"testing"
	"time"
)

const stdioInheritedHelperEnv = "AGENTSTATUS_M5_STDIO_INHERITED_HELPER"

func TestM5StdioInheritedBlockingPipeReclaimedSubprocess(t *testing.T) {
	if os.Getenv(stdioInheritedHelperEnv) == "1" {
		m5StdioInheritedBlockingPipeHelper()
		return
	}

	readEnd, writeEnd, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stdinRead, stdinWrite, err := os.Pipe()
	if err != nil {
		_ = readEnd.Close()
		_ = writeEnd.Close()
		t.Fatal(err)
	}
	// Clear O_NONBLOCK on the inherited stdout write end so the child sees a
	// blocking pipe whose *os.File deadlines are unavailable.
	if err := syscall.SetNonblock(int(writeEnd.Fd()), false); err != nil {
		_ = readEnd.Close()
		_ = writeEnd.Close()
		_ = stdinRead.Close()
		_ = stdinWrite.Close()
		t.Fatal(err)
	}

	cmd := exec.Command(os.Args[0], "-test.run=^TestM5StdioInheritedBlockingPipeReclaimedSubprocess$")
	cmd.Env = append(os.Environ(), stdioInheritedHelperEnv+"=1")
	cmd.Stdout = writeEnd
	cmd.Stdin = stdinRead
	var stderr bytes.Buffer
	cmd.Stderr = &stderr
	if err := cmd.Start(); err != nil {
		_ = readEnd.Close()
		_ = writeEnd.Close()
		_ = stdinRead.Close()
		_ = stdinWrite.Close()
		t.Fatal(err)
	}
	// The child owns the only stdout writer from here on. Keep readEnd open
	// and stop reading once the handshake line arrives.
	_ = writeEnd.Close()
	_ = stdinRead.Close()
	reaped := false
	defer func() {
		_ = stdinWrite.Close()
		if !reaped {
			_ = cmd.Process.Kill()
			_, _ = cmd.Process.Wait()
		}
		_ = readEnd.Close()
	}()

	readyCh := make(chan error, 1)
	go func() {
		line, err := bufio.NewReader(readEnd).ReadString('\n')
		if err == nil && strings.TrimSpace(line) != "ready" {
			err = fmt.Errorf("unexpected handshake %q", line)
		}
		readyCh <- err
	}()
	select {
	case err := <-readyCh:
		if err != nil {
			t.Fatalf("child handshake: %v (stderr=%s)", err, stderr.String())
		}
	case <-time.After(15 * time.Second):
		t.Fatalf("child did not signal ready (stderr=%s)", stderr.String())
	}

	// Let the child enter a blocked write on the full pipe, then ask it to
	// abort without reading or closing the read end.
	time.Sleep(200 * time.Millisecond)
	if _, err := stdinWrite.Write([]byte("a")); err != nil {
		t.Fatalf("signal child: %v", err)
	}
	waitCh := make(chan error, 1)
	go func() { waitCh <- cmd.Wait() }()
	select {
	case err := <-waitCh:
		reaped = true
		if err != nil {
			t.Fatalf("child did not reclaim blocked stdout write: %v (stderr=%s)", err, stderr.String())
		}
	case <-time.After(4 * time.Second):
		t.Fatalf("child stayed blocked after abort (stderr=%s)", stderr.String())
	}
}

func m5StdioInheritedBlockingPipeHelper() {
	sw := newStdioWriter(os.Stdout, 10*time.Second)
	if _, err := sw.Write([]byte("ready\n")); err != nil {
		fmt.Fprintf(os.Stderr, "handshake write failed: %v\n", err)
		os.Exit(2)
	}
	done := make(chan error, 1)
	go func() {
		_, err := sw.Write(bytes.Repeat([]byte("x"), 512*1024))
		done <- err
	}()
	var b [1]byte
	_, _ = os.Stdin.Read(b[:])
	sw.Abort()
	select {
	case err := <-done:
		if err == nil {
			fmt.Fprintln(os.Stderr, "blocked write unexpectedly succeeded")
			os.Exit(4)
		}
		os.Exit(0)
	case <-time.After(1500 * time.Millisecond):
		fmt.Fprintln(os.Stderr, "write still blocked after abort")
		os.Exit(3)
	}
}
