package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/internal/pinning"
)

func TestRosterPinCommandMatchesPinningHelper(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(7),
		Subject:               pkix.Name{CommonName: "agentstatus-pin-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	if err := os.WriteFile(certPath, certPEM, 0o600); err != nil {
		t.Fatal(err)
	}

	stdout, stderr, code := captureRosterCLI(t, "pin", "--cert", certPath)
	if code != 0 {
		t.Fatalf("roster pin exit=%d stderr=%q", code, stderr)
	}
	got := strings.TrimSpace(stdout)
	want := pinning.SPKISHA256(cert)
	if got != want {
		t.Fatalf("roster pin printed %q, pinning helper computed %q", got, want)
	}
	fromPEM, err := pinning.SPKISHA256FromPEM(certPEM)
	if err != nil {
		t.Fatal(err)
	}
	if fromPEM != got {
		t.Fatalf("SPKISHA256FromPEM = %q, roster pin = %q", fromPEM, got)
	}
}

func captureServeCLI(t *testing.T, args []string) (stdout, stderr string, code int) {
	t.Helper()
	oldOut, oldErr := os.Stdout, os.Stderr
	outR, outW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	errR, errW, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	os.Stdout, os.Stderr = outW, errW
	doneOut := make(chan string, 1)
	doneErr := make(chan string, 1)
	go func() { b, _ := io.ReadAll(outR); doneOut <- string(b) }()
	go func() { b, _ := io.ReadAll(errR); doneErr <- string(b) }()
	code = serveCLI(args)
	_ = outW.Close()
	_ = errW.Close()
	os.Stdout, os.Stderr = oldOut, oldErr
	stdout = <-doneOut
	stderr = <-doneErr
	_ = outR.Close()
	_ = errR.Close()
	return stdout, stderr, code
}

func TestServeCLITLSLoadErrorDoesNotDisclosePath(t *testing.T) {
	dir := t.TempDir()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(9),
		Subject:               pkix.Name{CommonName: "agentstatus-cli-tls-test"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              []string{"localhost"},
		IPAddresses:           []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	certPath := filepath.Join(dir, "cert.pem")
	if err := os.WriteFile(certPath, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), 0o600); err != nil {
		t.Fatal(err)
	}
	missingKey := filepath.Join(dir, "secret-path-missing-key.pem")
	_, stderr, code := captureServeCLI(t, []string{
		"--agent-id", "agent-cli-tls", "--http", "127.0.0.1:0",
		"--runtime-dir", filepath.Join(dir, "run"),
		"--tls-cert", certPath, "--tls-key", missingKey,
	})
	if code != 1 {
		t.Fatalf("serve CLI exit = %d, stderr=%q", code, stderr)
	}
	if !strings.Contains(stderr, "private key") || !strings.Contains(stderr, "unreadable") {
		t.Fatalf("serve CLI error not sanitized as expected: %q", stderr)
	}
	if strings.Contains(stderr, dir) || strings.Contains(stderr, missingKey) || strings.Contains(stderr, certPath) {
		t.Fatalf("serve CLI error disclosed a filesystem path: %q", stderr)
	}
}
