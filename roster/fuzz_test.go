package roster_test

import (
	"bytes"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mmini-bot/agentstatus/roster"
)

func rosterFuzzSeeds(t testing.TB) [][]byte {
	t.Helper()
	root := filepath.Join("..", "testdata", "roster")
	var seeds [][]byte
	err := filepath.WalkDir(root, func(path string, d fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if d.IsDir() || !strings.HasSuffix(path, ".json") {
			return nil
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		seeds = append(seeds, data)
		return nil
	})
	if err != nil {
		t.Fatalf("reading roster vectors: %v", err)
	}
	if len(seeds) == 0 {
		t.Fatal("no roster JSON seeds found")
	}
	seeds = append(seeds,
		[]byte(`{}`),
		[]byte(`[]`),
		[]byte(`{"version":1,"threshold":1,"signing_keys":[]}`),
	)
	return seeds
}

// FuzzRosterJSONDecodeAndCanonical exercises the public roster package's
// roster, anchor and draft decoders plus its canonical encoders with the
// test-vector corpus. Accepted input must round-trip byte-exactly, and no
// input may panic.
func FuzzRosterJSONDecodeAndCanonical(f *testing.F) {
	for _, seed := range rosterFuzzSeeds(f) {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, data []byte) {
		if r, err := roster.ParseRoster(data); err == nil {
			canonical, err := roster.CanonicalRosterBytes(r)
			if err != nil {
				t.Fatalf("CanonicalRosterBytes after ParseRoster: %v", err)
			}
			if !bytes.Equal(canonical, data) {
				t.Fatalf("ParseRoster accepted bytes that differ from canonical encoding\n got: %s\nwant: %s", data, canonical)
			}
			r2, err := roster.ParseRoster(canonical)
			if err != nil {
				t.Fatalf("canonical roster failed to reparse: %v", err)
			}
			canonical2, err := roster.CanonicalRosterBytes(r2)
			if err != nil || !bytes.Equal(canonical, canonical2) {
				t.Fatalf("canonical encoding is not stable: %v", err)
			}
			signing, err := roster.RosterSigningBytes(r)
			if err != nil {
				t.Fatalf("RosterSigningBytes: %v", err)
			}
			body, err := roster.EncodeRoster(r, false)
			if err != nil {
				t.Fatalf("EncodeRoster(false): %v", err)
			}
			wantSigning := append([]byte(roster.RosterDomain+"\n"), body...)
			if !bytes.Equal(signing, wantSigning) {
				t.Fatalf("RosterSigningBytes mismatch:\n got: %q\nwant: %q", signing, wantSigning)
			}
			draft := roster.DraftFromRoster(r)
			if draft == nil {
				t.Fatal("DraftFromRoster returned nil for accepted roster")
			}
			draftBytes, err := roster.EncodeDraft(draft)
			if err != nil {
				t.Fatalf("EncodeDraft: %v", err)
			}
			if _, err := roster.ParseDraft(draftBytes); err != nil {
				t.Fatalf("encoded draft from roster failed to reparse: %v", err)
			}
		}
		if a, err := roster.ParseAnchor(data); err == nil {
			canonical, err := roster.CanonicalAnchorBytes(a)
			if err != nil {
				t.Fatalf("CanonicalAnchorBytes after ParseAnchor: %v", err)
			}
			if !bytes.Equal(canonical, data) {
				t.Fatalf("ParseAnchor accepted bytes that differ from canonical encoding\n got: %s\nwant: %s", data, canonical)
			}
			if _, err := roster.ParseAnchor(canonical); err != nil {
				t.Fatalf("canonical anchor failed to reparse: %v", err)
			}
		}
		if d, err := roster.ParseDraft(data); err == nil {
			encoded, err := roster.EncodeDraft(d)
			if err != nil {
				t.Fatalf("EncodeDraft after ParseDraft: %v", err)
			}
			d2, err := roster.ParseDraft(encoded)
			if err != nil {
				t.Fatalf("encoded draft failed to reparse: %v", err)
			}
			encoded2, err := roster.EncodeDraft(d2)
			if err != nil || !bytes.Equal(encoded, encoded2) {
				t.Fatalf("draft encoding is not stable: %v", err)
			}
		}
	})
}
