package roster_test

import (
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

func TestPublicRosterVectors(t *testing.T) {
	root := filepath.Join("..", "testdata", "roster")
	anchorData, err := os.ReadFile(filepath.Join(root, "anchor.json"))
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := roster.ParseAnchor(anchorData)
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	cases := []struct {
		dir  string
		code string
	}{
		{"roster/001-valid", ""},
		{"roster/002-tampered-body", roster.CodeBadSignature},
		{"roster/003-unknown-kid", roster.CodeUnknownKID},
		{"roster/004-kid-mismatch", roster.CodeBadKID},
		{"roster/005-expired", roster.CodeExpired},
		{"roster/006-not-yet-valid", roster.CodeNotYetValid},
		{"roster/007-seq-regression", roster.CodeSeqRegression},
		{"roster/009-same-seq-identical", ""},
		{"roster/010-duplicate-member", roster.CodeDuplicateMember},
		{"roster/011-noncanonical-number", roster.CodeNoncanonical},
		{"roster/012-noncanonical-order", roster.CodeNoncanonical},
		{"roster/013-threshold-not-met", roster.CodeThresholdNotMet},
		{"roster/014-rotation", ""},
		{"roster/015-revocation-dropped", roster.CodeRevocationDropped},
		{"roster/016-holder-inconsistent", roster.CodeInconsistent},
	}
	for _, tc := range cases {
		v := roster.NewVerifier(anchor, 60*time.Second, nil)
		v.Now = func() time.Time { return now }
		if prev, err := os.ReadFile(filepath.Join(root, tc.dir, "prev.json")); err == nil {
			if _, err := v.Accept(prev); err != nil {
				t.Errorf("%s: prev rejected: %v", tc.dir, err)
				continue
			}
		}
		candidate, err := os.ReadFile(filepath.Join(root, tc.dir, "candidate.json"))
		if err != nil {
			t.Fatal(err)
		}
		_, err = v.Accept(candidate)
		if tc.code == "" {
			if err != nil {
				t.Errorf("%s: expected accept, got %v", tc.dir, err)
			}
		} else if roster.ErrorCode(err) != tc.code {
			t.Errorf("%s: code = %q, want %q (%v)", tc.dir, roster.ErrorCode(err), tc.code, err)
		}
	}
}

func TestSnapshotLookupsIncludePins(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("..", "testdata", "roster", "roster", "001-valid", "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	snap, err := roster.SnapshotFromBytes(data)
	if err != nil {
		t.Fatal(err)
	}
	if _, ok := snap.AgentByID("agent-build"); !ok {
		t.Fatal("agent lookup failed")
	}
	if _, ok := snap.CredentialByID("cred-ops-1"); !ok {
		t.Fatal("credential lookup failed")
	}
	pins, ok := snap.NodePins("node-a")
	if !ok || len(pins) != 1 || pins[0] != "5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a5a" {
		t.Fatalf("NodePins = %v, %v", pins, ok)
	}
}

func TestVerifierWithoutNewVerifierAcceptsCredentialRoster(t *testing.T) {
	root := filepath.Join("..", "testdata", "roster")
	anchorData, err := os.ReadFile(filepath.Join(root, "anchor.json"))
	if err != nil {
		t.Fatal(err)
	}
	anchor, err := roster.ParseAnchor(anchorData)
	if err != nil {
		t.Fatal(err)
	}
	candidate, err := os.ReadFile(filepath.Join(root, "roster", "001-valid", "candidate.json"))
	if err != nil {
		t.Fatal(err)
	}
	now := time.Date(2027, 1, 15, 12, 0, 0, 0, time.UTC)
	v := &roster.Verifier{
		Anchor: anchor,
		Now:    func() time.Time { return now },
	}
	if _, err := v.Accept(candidate); err != nil {
		t.Fatalf("Accept with zero-value Verifier: %v", err)
	}
	want := time.Date(2027, 2, 9, 0, 0, 0, 0, time.UTC)
	got, ok := v.CredentialLastNotAfter("cred-ops-1")
	if !ok || !got.Equal(want) {
		t.Fatalf("CredentialLastNotAfter = %v, %v; want %v, true", got, ok, want)
	}
}
