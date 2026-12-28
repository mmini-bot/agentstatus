package policy

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"io/fs"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/internal/roster"
	"github.com/mmini-bot/agentstatus/rosterauth"
)

func authHeaderFuzzSeeds(t testing.TB) []string {
	t.Helper()
	root := filepath.Join("..", "..", "testdata", "roster")
	var seeds []string
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".http") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		text := strings.ReplaceAll(string(data), "\r\n", "\n")
		found := false
		for _, line := range strings.Split(text, "\n") {
			if len(line) < len(rosterauth.HeaderName)+1 {
				continue
			}
			if !strings.EqualFold(line[:len(rosterauth.HeaderName)], rosterauth.HeaderName) {
				continue
			}
			rest := line[len(rosterauth.HeaderName):]
			if !strings.HasPrefix(rest, ":") {
				continue
			}
			seeds = append(seeds, strings.Trim(rest[1:], " \t"))
			found = true
		}
		if !found {
			seeds = append(seeds, "")
		}
		return nil
	})
	if err != nil {
		t.Fatalf("reading request vector headers: %v", err)
	}
	seeds = append(seeds,
		"v=1; node=node-c; aud=agent-build@node-a.example.net; ts=2027-01-15T12:00:00Z; nonce=c66975e148683d2b252432846cfe68be; cred=cred-read-1; sig="+strings.Repeat("0", 128),
		"v=1; node=; aud=; ts=; nonce=00000000000000000000000000000000; sig=x",
		"v=1; node=node-c; aud=a;b; ts=t; nonce=00000000000000000000000000000000; sig=x",
		"  v = 1 ; ; node=node-c ; aud=agent-build@node-a.example.net ; ts=2027-01-15T12:00:00Z ; nonce=00000000000000000000000000000000 ; sig=x ",
	)
	if len(seeds) == 0 {
		t.Fatal("no authentication header seeds found")
	}
	return seeds
}

// FuzzAuthHeaderAndSigningInput exercises the AgentStatus-Auth header parser
// and the ten-line request signing-input builder with values taken from the
// request vectors. Neither parser may panic, and every builder refusal must
// carry malformed_request.
func FuzzAuthHeaderAndSigningInput(f *testing.F) {
	for _, seed := range authHeaderFuzzSeeds(f) {
		f.Add(seed)
	}
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x42}, ed25519.SeedSize))
	emptyDigest := sha256.Sum256(nil)

	f.Fuzz(func(t *testing.T, value string) {
		single := make(http.Header)
		single.Add(rosterauth.HeaderName, value)
		vals := authHeaderValues(single)
		if len(vals) != 1 || vals[0] != value {
			t.Fatalf("authHeaderValues single = %#v, want %q", vals, value)
		}
		duplicate := make(http.Header)
		duplicate.Add(rosterauth.HeaderName, value)
		duplicate.Add(rosterauth.HeaderName, value)
		if got := authHeaderValues(duplicate); len(got) != 2 {
			t.Fatalf("authHeaderValues duplicate = %d values, want 2", len(got))
		}

		parsed, aerr := parseAuthHeaderValue(value)
		if aerr != nil {
			if aerr.code != "malformed_auth" || aerr.status != http.StatusUnauthorized {
				t.Fatalf("unexpected parse error %+v for %q", aerr, value)
			}
			return
		}
		if !roster.ValidNonce(parsed.nonce) {
			t.Fatalf("parser accepted invalid nonce %q", parsed.nonce)
		}
		if parsed.hasCred != (parsed.cred != "") {
			t.Fatalf("credential state hasCred=%v cred=%q", parsed.hasCred, parsed.cred)
		}
		in := rosterauth.RequestInput{
			Method:     "GET",
			Path:       "/mcp",
			Query:      "",
			Audience:   parsed.aud,
			Node:       parsed.node,
			Credential: parsed.cred,
			Timestamp:  parsed.ts,
			Nonce:      parsed.nonce,
			BodyDigest: emptyDigest,
		}
		signing, err := rosterauth.RequestSigningBytes(in)
		if err != nil {
			if rosterauth.ErrorCode(err) != rosterauth.CodeMalformedRequest {
				t.Fatalf("RequestSigningBytes error code = %q, want malformed_request (%v)", rosterauth.ErrorCode(err), err)
			}
			return
		}
		if !bytes.HasPrefix(signing, []byte(rosterauth.RequestDomain+"\n")) {
			t.Fatalf("signing input missing domain line: %q", signing)
		}
		if !bytes.HasSuffix(signing, []byte("\n")) || bytes.Count(signing, []byte("\n")) != 10 {
			t.Fatalf("signing input does not have ten LF-terminated lines: %q", signing)
		}
		signing2, err := rosterauth.RequestSigningBytes(in)
		if err != nil || !bytes.Equal(signing, signing2) {
			t.Fatalf("RequestSigningBytes not deterministic: %v", err)
		}
		header, err := rosterauth.SignRequestHeader(priv, in)
		if err != nil {
			t.Fatalf("SignRequestHeader failed after builder accepted input: %v", err)
		}
		header2, err := rosterauth.SignRequestHeader(priv, in)
		if err != nil || header != header2 {
			t.Fatalf("SignRequestHeader not deterministic: %v", err)
		}
		if !strings.HasPrefix(header, "v=1; node=") {
			t.Fatalf("signed header has unexpected shape: %q", header)
		}
	})
}
