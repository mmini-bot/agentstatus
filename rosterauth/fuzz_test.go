package rosterauth_test

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/rosterauth"
)

type requestSeed struct {
	method, path, query string
	audience, node      string
	credential, ts      string
	nonce, body         string
}

func splitSeedTarget(target string) (string, string) {
	if strings.HasPrefix(target, "/") {
		if i := strings.IndexByte(target, '?'); i >= 0 {
			return target[:i], target[i+1:]
		}
		return target, ""
	}
	if i := strings.Index(target, "://"); i >= 0 {
		rest := target[i+3:]
		if j := strings.IndexAny(rest, "/?"); j >= 0 {
			if rest[j] == '?' {
				return "/", rest[j+1:]
			}
			sub := rest[j:]
			if k := strings.IndexByte(sub, '?'); k >= 0 {
				return sub[:k], sub[k+1:]
			}
			return sub, ""
		}
		return "/", ""
	}
	return target, ""
}

func signingFuzzSeeds(t testing.TB) []requestSeed {
	t.Helper()
	root := filepath.Join("..", "testdata", "roster")
	var seeds []requestSeed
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
		idx := bytes.Index(data, []byte("\r\n\r\n"))
		if idx < 0 {
			return nil
		}
		head := string(data[:idx])
		body := string(data[idx+4:])
		lines := strings.Split(head, "\r\n")
		if len(lines) == 0 {
			return nil
		}
		parts := strings.SplitN(lines[0], " ", 3)
		if len(parts) != 3 {
			return nil
		}
		seed := requestSeed{method: parts[0], body: body}
		seed.path, seed.query = splitSeedTarget(parts[1])
		members := map[string]string{}
		for _, line := range lines[1:] {
			colon := strings.IndexByte(line, ':')
			if colon < 0 {
				continue
			}
			name := strings.TrimSpace(line[:colon])
			if !strings.EqualFold(name, rosterauth.HeaderName) {
				continue
			}
			value := strings.Trim(line[colon+1:], " \t")
			for _, part := range strings.Split(value, ";") {
				part = strings.Trim(part, " \t")
				if part == "" {
					continue
				}
				eq := strings.IndexByte(part, '=')
				if eq < 0 {
					continue
				}
				members[strings.Trim(part[:eq], " \t")] = strings.Trim(part[eq+1:], " \t")
			}
		}
		seed.audience = members["aud"]
		seed.node = members["node"]
		seed.credential = members["cred"]
		seed.ts = members["ts"]
		seed.nonce = members["nonce"]
		seeds = append(seeds, seed)
		return nil
	})
	if err != nil {
		t.Fatalf("reading request vectors: %v", err)
	}
	if len(seeds) == 0 {
		t.Fatal("no request signing seeds found")
	}
	seeds = append(seeds, requestSeed{
		method: "GET", path: "/v1/status", query: "a=b",
		audience: "agent-build@node-a.example.net", node: "node-b",
		credential: "cred-ops-1", ts: "2027-01-12T14:03:27Z",
		nonce: "7f3c2a9e0d4b11e8a6c5f0e1d2c3b4a5",
	})
	seeds = append(seeds, requestSeed{
		method: "POST", path: "/mcp\r\n", query: "\n",
		audience: "a@b", node: "node-c", ts: "t", nonce: "x",
	})
	return seeds
}

// FuzzRequestSigningBytes exercises the public ten-line request signing-input
// builder and signer with fields seeded from the request vectors. The builder
// must accept or refuse deterministically, refuse only with malformed_request,
// and otherwise produce exactly ten LF-terminated lines.
func FuzzRequestSigningBytes(f *testing.F) {
	for _, seed := range signingFuzzSeeds(f) {
		f.Add(seed.method, seed.path, seed.query, seed.audience, seed.node,
			seed.credential, seed.ts, seed.nonce, seed.body)
	}
	priv := ed25519.NewKeyFromSeed(bytes.Repeat([]byte{0x24}, ed25519.SeedSize))
	f.Fuzz(func(t *testing.T, method, path, query, audience, node, credential, ts, nonce, body string) {
		digest := sha256.Sum256([]byte(body))
		in := rosterauth.RequestInput{
			Method:     method,
			Path:       path,
			Query:      query,
			Audience:   audience,
			Node:       node,
			Credential: credential,
			Timestamp:  ts,
			Nonce:      nonce,
			BodyDigest: digest,
		}
		got, err := rosterauth.RequestSigningBytes(in)
		if err != nil {
			if rosterauth.ErrorCode(err) != rosterauth.CodeMalformedRequest {
				t.Fatalf("error code = %q, want malformed_request (%v)", rosterauth.ErrorCode(err), err)
			}
			return
		}
		lines := strings.Split(string(got), "\n")
		if len(lines) != 11 || lines[10] != "" {
			t.Fatalf("signing input does not have ten lines plus final LF: %q", got)
		}
		wantLines := []string{
			rosterauth.RequestDomain,
			method,
			path,
			query,
			audience,
			node,
			credential,
			ts,
			nonce,
			hex.EncodeToString(digest[:]),
		}
		for i, want := range wantLines {
			if lines[i] != want {
				t.Fatalf("signing line %d = %q, want %q", i+1, lines[i], want)
			}
		}
		got2, err := rosterauth.RequestSigningBytes(in)
		if err != nil || !bytes.Equal(got, got2) {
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
	})
}
