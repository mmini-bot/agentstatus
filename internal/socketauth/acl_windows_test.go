//go:build windows

package socketauth

import (
	"os"
	"path/filepath"
	"testing"
)

func TestWindowsTokenFileAndPrivateDirOwnerOnlyACL(t *testing.T) {
	dir := t.TempDir()
	if err := SecurePrivateDir(dir); err != nil {
		t.Fatalf("SecurePrivateDir: %v", err)
	}
	if err := verifyOwnerOnlyDACL(dir); err != nil {
		t.Fatalf("private dir DACL: %v", err)
	}
	sock := filepath.Join(dir, "control.sock")
	written, err := WriteTokenFile(sock)
	if err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	if err := verifyOwnerOnlyDACL(TokenPath(sock)); err != nil {
		t.Fatalf("token file DACL: %v", err)
	}
	got, err := ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}
	if !got.Equal(written) {
		t.Fatal("ReadTokenFile did not return the written token")
	}
	if err := RemoveTokenFile(sock); err != nil {
		t.Fatalf("RemoveTokenFile: %v", err)
	}
	if _, err := os.Stat(TokenPath(sock)); err == nil {
		t.Fatal("token file still exists after RemoveTokenFile")
	}
}

func TestWindowsPrivateTempDirAndTokenFileCreationACL(t *testing.T) {
	dir, err := MkdirTempPrivate("", "asck-")
	if err != nil {
		t.Fatalf("MkdirTempPrivate: %v", err)
	}
	defer os.RemoveAll(dir)
	if err := verifyOwnerOnlyDACL(dir); err != nil {
		t.Fatalf("private temp directory DACL: %v", err)
	}

	// A token file created in an otherwise unprotected directory must still
	// carry its owner-only DACL from the creation call itself.
	parent := t.TempDir()
	sock := filepath.Join(parent, "control.sock")
	written, err := WriteTokenFile(sock)
	if err != nil {
		t.Fatalf("WriteTokenFile: %v", err)
	}
	if err := verifyOwnerOnlyDACL(TokenPath(sock)); err != nil {
		t.Fatalf("token file DACL: %v", err)
	}
	got, err := ReadTokenFile(sock)
	if err != nil {
		t.Fatalf("ReadTokenFile: %v", err)
	}
	if !got.Equal(written) {
		t.Fatal("ReadTokenFile did not return the written token")
	}
	entries, err := os.ReadDir(parent)
	if err != nil {
		t.Fatalf("ReadDir: %v", err)
	}
	if len(entries) != 1 || entries[0].Name() != "control.sock.token" {
		t.Fatalf("unexpected token directory entries: %v", entries)
	}
}
