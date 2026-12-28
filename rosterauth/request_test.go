package rosterauth_test

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/rosterauth"
)

func parseSeedFile(t *testing.T, path string) ed25519.PrivateKey {
	t.Helper()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	s := strings.TrimSuffix(string(data), "\n")
	if !strings.HasPrefix(s, "ed25519-seed:") {
		t.Fatalf("bad key file %s", path)
	}
	seed, err := hex.DecodeString(strings.TrimPrefix(s, "ed25519-seed:"))
	if err != nil || len(seed) != ed25519.SeedSize {
		t.Fatalf("bad seed in %s", path)
	}
	return ed25519.NewKeyFromSeed(seed)
}

func TestRequestSigningBytesExactTenLines(t *testing.T) {
	empty := sha256.Sum256(nil)
	in := rosterauth.RequestInput{
		Method: "GET", Path: "/v1/status", Query: "",
		Audience: "agent-build@node-a.example.net", Node: "node-b",
		Credential: "cred-ops-1", Timestamp: "2027-01-12T14:03:27Z",
		Nonce: "7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5", BodyDigest: empty,
	}
	got, err := rosterauth.RequestSigningBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	want := "AGENTSTATUS-REQUEST-V1\nGET\n/v1/status\n\nagent-build@node-a.example.net\nnode-b\ncred-ops-1\n2027-01-12T14:03:27Z\n7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5\ne3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855\n"
	if string(got) != want {
		t.Fatalf("signing bytes mismatch\n got: %q\nwant: %q", got, want)
	}
	in.Credential = ""
	got, err = rosterauth.RequestSigningBytes(in)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Split(string(got), "\n")[6] != "" {
		t.Fatal("line 7 must be empty without a credential")
	}
	if _, err := rosterauth.RequestSigningBytes(rosterauth.RequestInput{
		Method: "GET", Path: "*", Audience: "a@b", Node: "n", Timestamp: "t", Nonce: "x",
	}); rosterauth.ErrorCode(err) != rosterauth.CodeMalformedRequest {
		t.Fatalf("asterisk target code = %q, want malformed_request (%v)", rosterauth.ErrorCode(err), err)
	}
}

func TestSignerMatchesM4VectorsByteForByte(t *testing.T) {
	root := filepath.Join("..", "testdata", "roster")
	cases := []struct {
		dir  string
		node string
	}{
		{"request/001-valid", "node-c"},
		{"request/008-holder-valid", "node-b"},
	}
	for _, tc := range cases {
		raw, err := os.ReadFile(filepath.Join(root, tc.dir, "step-1.http"))
		if err != nil {
			t.Fatal(err)
		}
		lines := strings.Split(strings.ReplaceAll(string(raw), "\r\n", "\n"), "\n")
		var haveHeader string
		for _, line := range lines {
			if strings.HasPrefix(strings.ToLower(line), "agentstatus-auth:") {
				haveHeader = strings.TrimSpace(line[len("AgentStatus-Auth:"):])
			}
		}
		if haveHeader == "" {
			t.Fatalf("%s: no AgentStatus-Auth header", tc.dir)
		}
		members := map[string]string{}
		for _, part := range strings.Split(haveHeader, ";") {
			part = strings.TrimSpace(part)
			kv := strings.SplitN(part, "=", 2)
			if len(kv) != 2 {
				t.Fatalf("%s: malformed member %q", tc.dir, part)
			}
			members[strings.TrimSpace(kv[0])] = strings.TrimSpace(kv[1])
		}
		in := rosterauth.RequestInput{
			Method:     "GET",
			Path:       "/mcp",
			Query:      "",
			Audience:   members["aud"],
			Node:       members["node"],
			Credential: members["cred"],
			Timestamp:  members["ts"],
			Nonce:      members["nonce"],
			BodyDigest: sha256.Sum256(nil),
		}
		priv := parseSeedFile(t, filepath.Join(root, "keys", tc.node+".key"))
		got, err := rosterauth.SignRequestHeader(priv, in)
		if err != nil {
			t.Fatal(err)
		}
		if got != haveHeader {
			t.Errorf("%s: signer output differs\n got: %s\nwant: %s", tc.dir, got, haveHeader)
		}
	}
}

func TestRequestSignerErrorsAreTyped(t *testing.T) {
	priv := parseSeedFile(t, filepath.Join("..", "testdata", "roster", "keys", "node-c.key"))
	_, err := rosterauth.SignRequestHeader(priv, rosterauth.RequestInput{
		Method: "GET", Path: "/mcp\r\n", Audience: "a@b", Node: "node-c",
		Timestamp: "2027-01-12T14:03:27Z", Nonce: strings.Repeat("a", 32),
	})
	var re *rosterauth.Error
	if !errors.As(err, &re) || re.Code != rosterauth.CodeMalformedRequest {
		t.Fatalf("error = %v, want malformed_request", err)
	}
	if rosterauth.ErrorCode(err) != rosterauth.CodeMalformedRequest {
		t.Fatalf("ErrorCode = %q", rosterauth.ErrorCode(err))
	}
}
