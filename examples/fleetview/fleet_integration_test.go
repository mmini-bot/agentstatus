package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

func TestTwoEndpointFleetOneShot(t *testing.T) {
	bin := buildFleetview(t)

	t.Run("T1 both endpoints up text table", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--timeout", "5s")...)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		lines := strings.Split(strings.TrimSpace(stdout), "\n")
		if len(lines) != 3 {
			t.Fatalf("table lines = %d, want header + 2 rows:\n%s", len(lines), stdout)
		}
		if !strings.HasPrefix(lines[0], "AGENT") || !strings.Contains(lines[0], "NOTE") {
			t.Fatalf("missing table header: %q", lines[0])
		}
		var rowA, rowB string
		for _, line := range lines[1:] {
			if strings.HasPrefix(line, "a1 ") {
				rowA = line
			}
			if strings.HasPrefix(line, "b1 ") {
				rowB = line
			}
		}
		if rowA == "" || rowB == "" {
			t.Fatalf("rows missing for a1/b1:\n%s", stdout)
		}
		fieldsA := strings.Fields(rowA)
		fieldsB := strings.Fields(rowB)
		if len(fieldsA) < 5 || fieldsA[1] != "node-a" || fieldsA[2] != "2" || fieldsA[3] != "busy" {
			t.Fatalf("a1 row = %q", rowA)
		}
		if len(fieldsB) < 5 || fieldsB[1] != "node-b" || fieldsB[2] != "3" || fieldsB[3] != "busy" {
			t.Fatalf("b1 row = %q", rowB)
		}
		if strings.Contains(stdout, "Synthetic sensitive") || strings.Contains(stdout, "Avery Synthetic") {
			t.Fatalf("text table leaked sensitive data:\n%s", stdout)
		}
	})

	t.Run("T2 wrong pin on b1", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		rig.endpoints["b1"].setCert(makeCert(t, "unpinned").tlsCert)
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--json")...)
		if code != 1 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		results := decodeJSONResults(t, stdout)
		byID := mapResults(results)
		if got := byID["a1"]; !got.Reachable || got.Level == nil || *got.Level != 2 || got.Error != nil {
			t.Fatalf("a1 affected by b1 pin failure: %+v", got)
		}
		if got := byID["b1"]; got.Reachable || got.Error == nil || *got.Error != "tls_pin_mismatch" || got.Level != nil || !isJSONNull(got.Status) {
			t.Fatalf("b1 = %+v, want unknown tls_pin_mismatch", got)
		}
	})

	t.Run("T3 revoking roster on E2", func(t *testing.T) {
		rig := startFleetRig(t, nil, func(s *rosterSpec) {
			s.seq = 2
			s.revokedCreds = append(s.revokedCreds, roster.RevokedCredential{ID: "cred-operate-b1", Seq: 2})
			kept := s.credentials[:0]
			for _, c := range s.credentials {
				if c.ID != "cred-operate-b1" {
					kept = append(kept, c)
				}
			}
			s.credentials = kept
		})
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--json")...)
		if code != 1 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		byID := mapResults(decodeJSONResults(t, stdout))
		got := byID["b1"]
		if got.Reachable || got.Error == nil || *got.Error != "auth:revoked_credential" || got.Level == nil || *got.Level != 0 {
			t.Fatalf("b1 = %+v, want unknown auth:revoked_credential at level 0", got)
		}
		if a := byID["a1"]; !a.Reachable || a.Level == nil || *a.Level != 2 {
			t.Fatalf("a1 = %+v, want unaffected", a)
		}
	})

	t.Run("T4 E1 stopped is unreachable", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		rig.endpoints["a1"].stop()
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--json")...)
		if code != 1 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		byID := mapResults(decodeJSONResults(t, stdout))
		got := byID["a1"]
		if got.Reachable || got.Error == nil || *got.Error != "unreachable" || got.Level != nil {
			t.Fatalf("a1 = %+v, want unknown unreachable", got)
		}
		if b := byID["b1"]; !b.Reachable || b.Level == nil || *b.Level != 3 {
			t.Fatalf("b1 = %+v, want unaffected", b)
		}
	})

	t.Run("T5 tampered roster sends no requests", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		data, err := os.ReadFile(rig.rosterPath)
		if err != nil {
			t.Fatal(err)
		}
		tampered := strings.Replace(string(data), `"seq":1`, `"seq":2`, 1)
		if tampered == string(data) {
			t.Fatal("could not tamper roster seq")
		}
		tamperedPath := filepath.Join(rig.dir, "tampered.json")
		if err := os.WriteFile(tamperedPath, []byte(tampered), 0o600); err != nil {
			t.Fatal(err)
		}
		args := []string{
			"--roster", tamperedPath,
			"--anchor", rig.anchorPath,
			"--key", rig.keyPath,
			"--node", "node-c",
		}
		stdout, stderr, code := runFleetview(t, bin, args...)
		if code != 3 {
			t.Fatalf("exit=%d stderr=%q stdout=%q, want 3", code, stderr, stdout)
		}
		if !strings.Contains(stderr, "bad_signature") {
			t.Fatalf("stderr = %q, want bad_signature", stderr)
		}
		if stdout != "" {
			t.Fatalf("stdout should be empty on local error: %q", stdout)
		}
		countA, countB := rig.counts()
		if countA != 0 || countB != 0 {
			t.Fatalf("requests sent despite refused roster: a=%d b=%d", countA, countB)
		}
	})

	t.Run("T6 unsafe key permissions and node key mismatch", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		badKey := filepath.Join(rig.dir, "bad-mode.key")
		data, err := os.ReadFile(rig.keyPath)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(badKey, data, 0o644); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(badKey, 0o644); err != nil {
			t.Fatal(err)
		}
		args := []string{
			"--roster", rig.rosterPath,
			"--anchor", rig.anchorPath,
			"--key", badKey,
			"--node", "node-c",
		}
		_, stderr, code := runFleetview(t, bin, args...)
		if code != 3 {
			t.Fatalf("unsafe key exit=%d stderr=%q, want 3", code, stderr)
		}
		countA, countB := rig.counts()
		if countA != 0 || countB != 0 {
			t.Fatalf("requests sent with unsafe key: a=%d b=%d", countA, countB)
		}

		wrongKeyPath := writeKeyFile(t, rig.dir, "node-a.key", testKey(t, "node-a").Private)
		args = []string{
			"--roster", rig.rosterPath,
			"--anchor", rig.anchorPath,
			"--key", wrongKeyPath,
			"--node", "node-c",
		}
		_, stderr, code = runFleetview(t, bin, args...)
		if code != 3 {
			t.Fatalf("node key mismatch exit=%d stderr=%q, want 3", code, stderr)
		}
		if !strings.Contains(stderr, "mismatch") {
			t.Fatalf("stderr = %q, want node/key mismatch diagnostic", stderr)
		}
	})

	t.Run("T7 json output", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--json")...)
		if code != 0 {
			t.Fatalf("exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		results := decodeJSONResults(t, stdout)
		if len(results) != 2 || results[0].AgentID != "a1" || results[1].AgentID != "b1" {
			t.Fatalf("results not sorted by agent id: %+v", results)
		}
		if results[0].Audience != "a1@"+strings.Split(rig.addrA, ":")[0] {
			t.Fatalf("a1 audience = %q", results[0].Audience)
		}
		if results[1].Credential == nil || *results[1].Credential != "cred-operate-b1" {
			t.Fatalf("b1 credential = %v", results[1].Credential)
		}
		for _, r := range results {
			if !r.Reachable || r.Error != nil || r.Level == nil || r.Status == nil {
				t.Fatalf("result not reachable/complete: %+v", r)
			}
			var status map[string]json.RawMessage
			if err := json.Unmarshal(r.Status, &status); err != nil {
				t.Fatalf("status JSON: %v", err)
			}
			if _, ok := status["sensitive"]; ok {
				t.Fatalf("sensitive present without --include-sensitive: %s", r.Status)
			}
			if _, ok := status["withheld"]; !ok {
				t.Fatalf("withheld missing: %s", r.Status)
			}
		}
		if strings.Contains(stdout, "Synthetic sensitive") || strings.Contains(stdout, "Avery Synthetic") {
			t.Fatalf("JSON leaked sensitive data:\n%s", stdout)
		}
	})

	t.Run("T8 holder credentials with and without sensitive flag", func(t *testing.T) {
		rig := startFleetRig(t, func(s *rosterSpec) {
			s.agentHolders = []string{"node-c"}
			now := time.Now().UTC().Truncate(time.Second)
			s.credentials = []roster.Credential{
				{ID: "cred-hold-a1", Node: "node-c", Scope: "hold", Agents: []string{"a1"}, HolderFor: []string{"a1"}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(2 * time.Hour)},
				{ID: "cred-operate-a1", Node: "node-c", Scope: "operate", Agents: []string{"a1"}, HolderFor: []string{}, NotBefore: now.Add(-time.Hour), NotAfter: now.Add(24 * time.Hour)},
			}
		}, nil)
		args := append(rig.baseArgs(), "--agent", "a1", "--json")
		stdout, stderr, code := runFleetview(t, bin, args...)
		if code != 0 {
			t.Fatalf("without flag: exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		results := decodeJSONResults(t, stdout)
		if len(results) != 1 {
			t.Fatalf("without flag results = %d", len(results))
		}
		got := results[0]
		if got.Level == nil || *got.Level != 3 {
			t.Fatalf("without flag level = %v, want 3", got.Level)
		}
		if got.Credential == nil || *got.Credential != "cred-operate-a1" {
			t.Fatalf("without flag credential = %v, want cred-operate-a1", got.Credential)
		}
		var status map[string]json.RawMessage
		if err := json.Unmarshal(got.Status, &status); err != nil {
			t.Fatal(err)
		}
		if _, ok := status["sensitive"]; ok {
			t.Fatalf("without flag exposed sensitive: %s", got.Status)
		}

		stdout, stderr, code = runFleetview(t, bin, append(args, "--include-sensitive")...)
		if code != 0 {
			t.Fatalf("with flag: exit=%d stderr=%q stdout=%q", code, stderr, stdout)
		}
		results = decodeJSONResults(t, stdout)
		if len(results) != 1 {
			t.Fatalf("with flag results = %d", len(results))
		}
		got = results[0]
		if got.Level == nil || *got.Level != 4 {
			t.Fatalf("with flag level = %v, want 4", got.Level)
		}
		if got.Credential == nil || *got.Credential != "cred-hold-a1" {
			t.Fatalf("with flag credential = %v, want cred-hold-a1", got.Credential)
		}
		status = map[string]json.RawMessage{}
		if err := json.Unmarshal(got.Status, &status); err != nil {
			t.Fatal(err)
		}
		if _, ok := status["sensitive"]; !ok {
			t.Fatalf("with flag missing sensitive: %s", got.Status)
		}
		if !strings.Contains(string(got.Status), "Synthetic sensitive summary marker.") {
			t.Fatalf("with flag sensitive content missing: %s", got.Status)
		}
	})

	t.Run("usage watch and empty selection exit codes", func(t *testing.T) {
		if _, stderr, code := runFleetview(t, bin, "--watch"); code != 2 {
			t.Fatalf("--watch exit=%d stderr=%q, want 2", code, stderr)
		}
		if _, stderr, code := runFleetview(t, bin, "--roster", "x"); code != 2 {
			t.Fatalf("missing flags exit=%d stderr=%q, want 2", code, stderr)
		}
		rig := startFleetRig(t, nil, nil)
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--agent", "missing", "--json")...)
		if code != 0 {
			t.Fatalf("empty selection exit=%d stderr=%q stdout=%q, want 0", code, stderr, stdout)
		}
		if strings.TrimSpace(stdout) != "[]" {
			t.Fatalf("empty selection stdout = %q, want []", stdout)
		}
		if !strings.Contains(stderr, "no agents selected") {
			t.Fatalf("empty selection stderr = %q, want note", stderr)
		}
		countA, countB := rig.counts()
		if countA != 0 || countB != 0 {
			t.Fatalf("empty selection sent requests: a=%d b=%d", countA, countB)
		}
	})

	t.Run("filters and explicit credential", func(t *testing.T) {
		rig := startFleetRig(t, nil, nil)
		stdout, stderr, code := runFleetview(t, bin, append(rig.baseArgs(), "--agent", "b1", "--json")...)
		if code != 0 {
			t.Fatalf("--agent b1 exit=%d stderr=%q", code, stderr)
		}
		results := decodeJSONResults(t, stdout)
		if len(results) != 1 || results[0].AgentID != "b1" || results[0].Level == nil || *results[0].Level != 3 {
			t.Fatalf("--agent b1 results = %+v", results)
		}
		stdout, stderr, code = runFleetview(t, bin, append(rig.baseArgs(), "--owner", "node-a", "--json")...)
		if code != 0 {
			t.Fatalf("--owner node-a exit=%d stderr=%q", code, stderr)
		}
		results = decodeJSONResults(t, stdout)
		if len(results) != 1 || results[0].AgentID != "a1" {
			t.Fatalf("--owner results = %+v", results)
		}
		stdout, stderr, code = runFleetview(t, bin, append(rig.baseArgs(), "--min-level", "3", "--json")...)
		if code != 0 {
			t.Fatalf("--min-level 3 exit=%d stderr=%q", code, stderr)
		}
		results = decodeJSONResults(t, stdout)
		if len(results) != 1 || results[0].AgentID != "b1" {
			t.Fatalf("--min-level results = %+v", results)
		}
		stdout, stderr, code = runFleetview(t, bin, append(rig.baseArgs(), "--state", "available", "--json")...)
		if code != 0 {
			t.Fatalf("--state available exit=%d stderr=%q", code, stderr)
		}
		if strings.TrimSpace(stdout) != "[]" {
			t.Fatalf("--state available stdout = %q, want []", stdout)
		}
		// An explicit credential is used only for agents it covers. b1 is out
		// of its agent list, sends no credential and falls back to the role
		// baseline, which is level 0 here.
		stdout, stderr, code = runFleetview(t, bin, append(rig.baseArgs(), "--cred", "cred-read-a1", "--json")...)
		if code != 1 {
			t.Fatalf("explicit cred exit=%d stderr=%q", code, stderr)
		}
		byID := mapResults(decodeJSONResults(t, stdout))
		if a := byID["a1"]; !a.Reachable || a.Level == nil || *a.Level != 2 || a.Credential == nil || *a.Credential != "cred-read-a1" {
			t.Fatalf("explicit cred a1 = %+v", a)
		}
		if b := byID["b1"]; b.Reachable || b.Error == nil || *b.Error != "auth:insufficient_level" || b.Credential != nil || b.Level == nil || *b.Level != 0 {
			t.Fatalf("explicit cred b1 = %+v", b)
		}
	})
}

func decodeJSONResults(t *testing.T, stdout string) []agentResult {
	t.Helper()
	var results []agentResult
	if err := json.Unmarshal([]byte(stdout), &results); err != nil {
		t.Fatalf("decoding JSON output: %v\n%s", err, stdout)
	}
	return results
}

func isJSONNull(raw json.RawMessage) bool {
	return len(raw) == 0 || strings.TrimSpace(string(raw)) == "null"
}

func mapResults(results []agentResult) map[string]agentResult {
	out := make(map[string]agentResult, len(results))
	for _, r := range results {
		out[r.AgentID] = r
	}
	return out
}
