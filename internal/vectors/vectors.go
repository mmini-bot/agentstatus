// Package vectors loads and runs the roster and request test vectors from
// section 8 of docs/roster-spec.md.
package vectors

import (
	"bytes"
	"context"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/textproto"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
	"github.com/mmini-bot/agentstatus/internal/roster"
)

// Required roster vector directory names from section 8.2.
var RequiredRosterVectors = []string{
	"001-valid",
	"002-tampered-body",
	"003-unknown-kid",
	"004-kid-mismatch",
	"005-expired",
	"006-not-yet-valid",
	"007-seq-regression",
	"008-fork",
	"009-same-seq-identical",
	"010-duplicate-member",
	"011-noncanonical-number",
	"012-noncanonical-order",
	"013-threshold-not-met",
	"014-rotation",
	"015-revocation-dropped",
	"016-holder-inconsistent",
	"017-rotation-new-only",
}

// Required request vector directory names from section 8.2.
var RequiredRequestVectors = []string{
	"001-valid",
	"002-replay-outside-skew",
	"003-nonce-reuse",
	"004-wrong-audience",
	"005-revoked-credential",
	"006-holder-escalation-role",
	"007-holder-escalation-cred",
	"008-holder-valid",
	"009-missing-header",
	"010-tampered-body",
	"011-unknown-member",
	"012-nonce-cache-full",
	"013-startup-guard",
}

// Result is the outcome of one vector.
type Result struct {
	Name     string
	Passed   bool
	Expected string
	Actual   string
	Err      string
}

type rosterCase struct {
	Description    string                     `json:"description"`
	Now            string                     `json:"now"`
	StartedAt      string                     `json:"started_at"`
	ConfigOverride map[string]json.RawMessage `json:"config_override"`
	Result         string                     `json:"result"`
	Error          string                     `json:"error"`
	Steps          []requestStep              `json:"steps"`
}

type requestCase struct {
	Description    string                     `json:"description"`
	Now            string                     `json:"now"`
	StartedAt      string                     `json:"started_at"`
	ConfigOverride map[string]json.RawMessage `json:"config_override"`
	Steps          []requestStep              `json:"steps"`
}

type requestStep struct {
	Request       string `json:"request"`
	Now           string `json:"now"`
	RequiredLevel int    `json:"required_level"`
	Expect        struct {
		Error  *string `json:"error"`
		Level  int     `json:"level"`
		Status int     `json:"status"`
	} `json:"expect"`
}

type vectorConfig struct {
	Skew           time.Duration
	ScopeTable     map[string]policy.Level
	RoleBaseline   map[string]policy.Level
	NonceCapacity  int
	PerNodeQuota   int
	BodyLimit      int
	NodeID         string
	AgentID        string
	StartedAtFixed bool
}

// RunDir runs every vector under dir. It returns an error if the directory
// layout is incomplete, a required vector is missing, or either vector
// directory is empty.
func RunDir(dir string) ([]Result, error) {
	anchorPath := filepath.Join(dir, "anchor.json")
	if _, err := os.Stat(anchorPath); err != nil {
		return nil, fmt.Errorf("vector directory missing anchor.json: %w", err)
	}
	configPath := filepath.Join(dir, "config.json")
	baseCfgRaw, err := os.ReadFile(configPath)
	if err != nil {
		return nil, fmt.Errorf("vector directory missing config.json: %w", err)
	}
	var baseRaw map[string]json.RawMessage
	if err := json.Unmarshal(baseCfgRaw, &baseRaw); err != nil {
		return nil, fmt.Errorf("config.json: %w", err)
	}
	baseCfg, err := parseVectorConfig(baseRaw)
	if err != nil {
		return nil, err
	}
	rosterDir := filepath.Join(dir, "roster")
	requestDir := filepath.Join(dir, "request")
	rosterNames, err := listVectorDirs(rosterDir)
	if err != nil {
		return nil, err
	}
	requestNames, err := listVectorDirs(requestDir)
	if err != nil {
		return nil, err
	}
	if len(rosterNames) == 0 {
		return nil, fmt.Errorf("roster vector directory is empty")
	}
	if len(requestNames) == 0 {
		return nil, fmt.Errorf("request vector directory is empty")
	}
	for _, req := range RequiredRosterVectors {
		if _, ok := rosterNames[req]; !ok {
			return nil, fmt.Errorf("missing required roster vector %s", req)
		}
	}
	for _, req := range RequiredRequestVectors {
		if _, ok := requestNames[req]; !ok {
			return nil, fmt.Errorf("missing required request vector %s", req)
		}
	}
	var results []Result
	for _, name := range sortedKeys(rosterNames) {
		results = append(results, runRosterVector(dir, name, anchorPath, baseRaw, baseCfg))
	}
	for _, name := range sortedKeys(requestNames) {
		results = append(results, runRequestVector(dir, name, baseRaw, baseCfg))
	}
	return results, nil
}

func listVectorDirs(root string) (map[string]bool, error) {
	entries, err := os.ReadDir(root)
	if err != nil {
		return nil, fmt.Errorf("reading vector directory %s: %w", root, err)
	}
	out := make(map[string]bool)
	for _, e := range entries {
		if !e.IsDir() {
			continue
		}
		name := e.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		out[name] = true
	}
	return out, nil
}

func sortedKeys(m map[string]bool) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

func parseVectorConfig(raw map[string]json.RawMessage) (vectorConfig, error) {
	cfg := vectorConfig{
		Skew:          60 * time.Second,
		NonceCapacity: 65536,
		PerNodeQuota:  4096,
		BodyLimit:     1 << 20,
	}
	for k, v := range raw {
		key := strings.ToLower(k)
		switch key {
		case "skew", "skew_seconds":
			d, err := parseDurationValue(v)
			if err != nil {
				return cfg, fmt.Errorf("config %s: %w", k, err)
			}
			cfg.Skew = d
		case "scope_table":
			var m map[string]int
			if err := json.Unmarshal(v, &m); err != nil {
				return cfg, fmt.Errorf("config scope_table: %w", err)
			}
			cfg.ScopeTable = make(map[string]policy.Level, len(m))
			for name, lvl := range m {
				cfg.ScopeTable[name] = policy.Level(lvl)
			}
		case "role_baseline":
			var m map[string]int
			if err := json.Unmarshal(v, &m); err != nil {
				return cfg, fmt.Errorf("config role_baseline: %w", err)
			}
			cfg.RoleBaseline = make(map[string]policy.Level, len(m))
			for name, lvl := range m {
				cfg.RoleBaseline[name] = policy.Level(lvl)
			}
		case "nonce_capacity", "nonce_total_capacity":
			if err := json.Unmarshal(v, &cfg.NonceCapacity); err != nil {
				return cfg, fmt.Errorf("config %s: %w", k, err)
			}
		case "nonce_per_node_capacity", "per_node_nonce_capacity", "nonce_node_quota":
			if err := json.Unmarshal(v, &cfg.PerNodeQuota); err != nil {
				return cfg, fmt.Errorf("config %s: %w", k, err)
			}
		case "body_limit_bytes", "request_body_limit", "body_limit":
			if err := json.Unmarshal(v, &cfg.BodyLimit); err != nil {
				return cfg, fmt.Errorf("config %s: %w", k, err)
			}
		case "node_id", "local_node_id", "verifier_node_id":
			if err := json.Unmarshal(v, &cfg.NodeID); err != nil {
				return cfg, fmt.Errorf("config %s: %w", k, err)
			}
		case "agent_id", "local_agent_id", "verifier_agent_id":
			if err := json.Unmarshal(v, &cfg.AgentID); err != nil {
				return cfg, fmt.Errorf("config %s: %w", k, err)
			}
		}
	}
	return cfg, nil
}

func parseDurationValue(raw json.RawMessage) (time.Duration, error) {
	trimmed := bytes.TrimSpace(raw)
	if len(trimmed) == 0 {
		return 0, errors.New("empty duration")
	}
	if trimmed[0] == '"' {
		var s string
		if err := json.Unmarshal(trimmed, &s); err != nil {
			return 0, err
		}
		return time.ParseDuration(s)
	}
	var secs float64
	if err := json.Unmarshal(trimmed, &secs); err != nil {
		return 0, err
	}
	return time.Duration(secs * float64(time.Second)), nil
}

func mergedConfig(base map[string]json.RawMessage, override map[string]json.RawMessage) map[string]json.RawMessage {
	out := make(map[string]json.RawMessage, len(base)+len(override))
	for k, v := range base {
		out[k] = v
	}
	for k, v := range override {
		out[k] = v
	}
	return out
}

func parseNow(s string) (time.Time, error) {
	t, ok := roster.ParseTimestamp(s)
	if !ok {
		return time.Time{}, fmt.Errorf("invalid timestamp %q", s)
	}
	return t, nil
}

func loadAnchorFromRoster(data []byte) (*roster.Anchor, error) {
	r, err := roster.ParseRoster(data)
	if err != nil {
		return nil, err
	}
	return &roster.Anchor{Version: r.Version, Threshold: r.Threshold, SigningKeys: r.SigningKeys}, nil
}

func runRosterVector(root, name, anchorPath string, baseRaw map[string]json.RawMessage, baseCfg vectorConfig) Result {
	vecDir := filepath.Join(root, "roster", name)
	res := Result{Name: "roster/" + name}
	fail := func(format string, args ...any) Result {
		res.Passed = false
		res.Err = fmt.Sprintf(format, args...)
		res.Actual = "runner error"
		return res
	}
	caseData, err := os.ReadFile(filepath.Join(vecDir, "case.json"))
	if err != nil {
		return fail("reading case.json: %v", err)
	}
	var c rosterCase
	if err := json.Unmarshal(caseData, &c); err != nil {
		return fail("parsing case.json: %v", err)
	}
	now, err := parseNow(c.Now)
	if err != nil {
		return fail("%v", err)
	}
	cfgRaw := mergedConfig(baseRaw, c.ConfigOverride)
	vcfg, err := parseVectorConfig(cfgRaw)
	if err != nil {
		return fail("%v", err)
	}
	anchorData, err := os.ReadFile(anchorPath)
	if err != nil {
		return fail("reading anchor.json: %v", err)
	}
	anchor, err := roster.ParseAnchor(anchorData)
	if err != nil {
		return fail("parsing anchor.json: %v", err)
	}
	verifier := roster.NewVerifier(anchor, vcfg.Skew, nil)
	verifier.Now = func() time.Time { return now }
	if prevData, err := os.ReadFile(filepath.Join(vecDir, "prev.json")); err == nil {
		if _, err := verifier.Accept(prevData); err != nil {
			return fail("prev.json was not accepted: %s", roster.ErrorCode(err))
		}
	}
	candidate, err := os.ReadFile(filepath.Join(vecDir, "candidate.json"))
	if err != nil {
		return fail("reading candidate.json: %v", err)
	}
	_, acceptErr := verifier.Accept(candidate)
	actual := "accept"
	if acceptErr != nil {
		actual = roster.ErrorCode(acceptErr)
		if actual == "" {
			actual = acceptErr.Error()
		}
	}
	expected := "accept"
	if c.Result == "refuse" || c.Error != "" {
		expected = c.Error
	}
	res.Expected = expected
	res.Actual = actual
	res.Passed = expected == actual
	if !res.Passed {
		return res
	}
	if len(c.Steps) > 0 {
		// Follow-up request steps (for the fork vector) run against a fresh
		// provider initialized from prev.json, then reloaded with candidate.
		prevData, err := os.ReadFile(filepath.Join(vecDir, "prev.json"))
		if err != nil {
			return fail("steps require prev.json: %v", err)
		}
		nowVar := now
		dir, err := os.MkdirTemp("", "agentstatus-vec-*")
		if err != nil {
			return fail("temp dir for steps: %v", err)
		}
		anchorPathTmp := filepath.Join(dir, "anchor.json")
		rosterPathTmp := filepath.Join(dir, "roster.json")
		if err := os.WriteFile(anchorPathTmp, anchorData, 0o600); err != nil {
			return fail("writing anchor for steps: %v", err)
		}
		if err := os.WriteFile(rosterPathTmp, prevData, 0o600); err != nil {
			return fail("writing prev for steps: %v", err)
		}
		started := now.Add(-time.Hour)
		if c.StartedAt != "" {
			t, err := parseNow(c.StartedAt)
			if err != nil {
				return fail("%v", err)
			}
			started = t
		}
		prov, aerr := policy.NewRosterProvider(policy.RosterConfig{
			Path:                 rosterPathTmp,
			AnchorPath:           anchorPathTmp,
			NodeID:               vcfg.NodeID,
			AgentID:              vcfg.AgentID,
			Skew:                 vcfg.Skew,
			ScopeTable:           vcfg.ScopeTable,
			RoleBaseline:         vcfg.RoleBaseline,
			NonceCapacity:        vcfg.NonceCapacity,
			NoncePerNodeCapacity: vcfg.PerNodeQuota,
			BodyLimit:            vcfg.BodyLimit,
			StartedAt:            started,
			Now:                  func() time.Time { return nowVar },
			ForkStateFile:        filepath.Join(dir, "fork.json"),
		})
		if aerr != nil || prov == nil {
			return fail("initializing provider for steps: %v", aerr)
		}
		if err := os.WriteFile(rosterPathTmp, candidate, 0o600); err != nil {
			return fail("writing candidate for steps: %v", err)
		}
		_ = prov.Reload()
		for _, step := range c.Steps {
			req, err := readRawRequest(filepath.Join(vecDir, step.Request))
			if err != nil {
				return fail("step %s: %v", step.Request, err)
			}
			stepNow := nowVar
			if step.Now != "" {
				t, err := parseNow(step.Now)
				if err != nil {
					return fail("step %s: %v", step.Request, err)
				}
				stepNow = t
			}
			nowVar = stepNow
			_, d, verr := prov.VerifyRequest(context.Background(), req, policy.Level(step.RequiredLevel))
			actualErr := ""
			actualStatus := 200
			actualLevel := int(d.Level)
			if verr != nil {
				actualErr, _ = policy.AuthErrorCode(verr)
				actualStatus = policy.AuthErrorStatus(verr)
				actualLevel = 0
			}
			expErr := ""
			if step.Expect.Error != nil {
				expErr = *step.Expect.Error
			}
			if actualErr != expErr || actualLevel != step.Expect.Level || actualStatus != step.Expect.Status {
				res.Passed = false
				res.Err = fmt.Sprintf("step %s: expected error=%q level=%d status=%d got error=%q level=%d status=%d",
					step.Request, expErr, step.Expect.Level, step.Expect.Status, actualErr, actualLevel, actualStatus)
				return res
			}
		}
	}
	return res
}

func runRequestVector(root, name string, baseRaw map[string]json.RawMessage, baseCfg vectorConfig) Result {
	vecDir := filepath.Join(root, "request", name)
	res := Result{Name: "request/" + name}
	fail := func(format string, args ...any) Result {
		res.Passed = false
		res.Err = fmt.Sprintf(format, args...)
		res.Actual = "runner error"
		return res
	}
	caseData, err := os.ReadFile(filepath.Join(vecDir, "case.json"))
	if err != nil {
		return fail("reading case.json: %v", err)
	}
	var c requestCase
	if err := json.Unmarshal(caseData, &c); err != nil {
		return fail("parsing case.json: %v", err)
	}
	now, err := parseNow(c.Now)
	if err != nil {
		return fail("%v", err)
	}
	cfgRaw := mergedConfig(baseRaw, c.ConfigOverride)
	vcfg, err := parseVectorConfig(cfgRaw)
	if err != nil {
		return fail("%v", err)
	}
	rosterData, err := os.ReadFile(filepath.Join(vecDir, "roster.json"))
	if err != nil {
		return fail("reading roster.json: %v", err)
	}
	anchor, err := loadAnchorFromRoster(rosterData)
	if err != nil {
		return fail("deriving anchor from roster.json: %v", err)
	}
	anchorBytes, err := roster.CanonicalAnchorBytes(anchor)
	if err != nil {
		return fail("encoding derived anchor: %v", err)
	}
	nowVar := now
	prov, err := buildVectorProviderWithNow(vcfg, anchorBytes, rosterData, c.StartedAt, func() time.Time { return nowVar })
	if err != nil {
		return fail("creating verifier: %v", err)
	}
	for _, step := range c.Steps {
		req, err := readRawRequest(filepath.Join(vecDir, step.Request))
		if err != nil {
			return fail("reading %s: %v", step.Request, err)
		}
		if step.Now != "" {
			t, err := parseNow(step.Now)
			if err != nil {
				return fail("step %s: %v", step.Request, err)
			}
			nowVar = t
		} else {
			nowVar = now
		}
		_, d, verr := prov.VerifyRequest(context.Background(), req, policy.Level(step.RequiredLevel))
		actualErr := ""
		actualStatus := 200
		actualLevel := int(d.Level)
		if verr != nil {
			actualErr, _ = policy.AuthErrorCode(verr)
			actualStatus = policy.AuthErrorStatus(verr)
			actualLevel = 0
		}
		expErr := ""
		if step.Expect.Error != nil {
			expErr = *step.Expect.Error
		}
		res.Expected = fmt.Sprintf("error=%q level=%d status=%d", expErr, step.Expect.Level, step.Expect.Status)
		res.Actual = fmt.Sprintf("error=%q level=%d status=%d", actualErr, actualLevel, actualStatus)
		if actualErr != expErr || actualLevel != step.Expect.Level || actualStatus != step.Expect.Status {
			res.Passed = false
			res.Err = fmt.Sprintf("step %s mismatch", step.Request)
			return res
		}
	}
	res.Passed = true
	return res
}

func buildVectorProviderWithNow(vcfg vectorConfig, anchorData, rosterData []byte, startedAt string, nowFn func() time.Time) (*policy.RosterProvider, error) {
	dir, err := os.MkdirTemp("", "agentstatus-vec-*")
	if err != nil {
		return nil, err
	}
	anchorPath := filepath.Join(dir, "anchor.json")
	rosterPath := filepath.Join(dir, "roster.json")
	if err := os.WriteFile(anchorPath, anchorData, 0o600); err != nil {
		return nil, err
	}
	if err := os.WriteFile(rosterPath, rosterData, 0o600); err != nil {
		return nil, err
	}
	started := nowFn().Add(-time.Hour)
	if startedAt != "" {
		t, err := parseNow(startedAt)
		if err != nil {
			return nil, err
		}
		started = t
	}
	cfg := policy.RosterConfig{
		Path:                 rosterPath,
		AnchorPath:           anchorPath,
		NodeID:               vcfg.NodeID,
		AgentID:              vcfg.AgentID,
		Skew:                 vcfg.Skew,
		ScopeTable:           vcfg.ScopeTable,
		RoleBaseline:         vcfg.RoleBaseline,
		NonceCapacity:        vcfg.NonceCapacity,
		NoncePerNodeCapacity: vcfg.PerNodeQuota,
		BodyLimit:            vcfg.BodyLimit,
		StartedAt:            started,
		Now:                  nowFn,
		ForkStateFile:        filepath.Join(dir, "fork.json"),
	}
	return policy.NewRosterProvider(cfg)
}

func readRawRequest(path string) (*policy.Request, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return ParseRawHTTPRequest(data)
}

// ParseRawHTTPRequest parses a raw HTTP/1.1 request with CRLF line endings
// into a policy.Request.
func ParseRawHTTPRequest(data []byte) (*policy.Request, error) {
	idx := bytes.Index(data, []byte("\r\n\r\n"))
	if idx < 0 {
		return nil, errors.New("request has no CRLFCRLF header terminator")
	}
	head := data[:idx]
	body := data[idx+4:]
	lines := strings.Split(string(head), "\r\n")
	if len(lines) == 0 || lines[0] == "" {
		return nil, errors.New("empty request line")
	}
	parts := strings.SplitN(lines[0], " ", 3)
	if len(parts) != 3 {
		return nil, fmt.Errorf("invalid request line %q", lines[0])
	}
	method, target := parts[0], parts[1]
	path, query := splitRawTarget(target)
	headers := make(http.Header)
	for _, line := range lines[1:] {
		cidx := strings.IndexByte(line, ':')
		if cidx < 0 {
			return nil, fmt.Errorf("invalid header line %q", line)
		}
		name := strings.TrimSpace(line[:cidx])
		value := strings.TrimLeft(line[cidx+1:], " \t")
		value = strings.TrimRight(value, " \t")
		key := textproto.CanonicalMIMEHeaderKey(name)
		headers[key] = append(headers[key], value)
	}
	sum := sha256.Sum256(body)
	return &policy.Request{
		Method:   method,
		Path:     path,
		Query:    query,
		Headers:  headers,
		BodyHash: sum,
		BodySize: len(body),
	}, nil
}

func splitRawTarget(target string) (string, string) {
	if target == "*" {
		return "*", ""
	}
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

// FormatResult renders a PASS or FAIL line in the section 7.3 format.
func FormatResult(r Result) string {
	if r.Passed {
		return "PASS " + r.Name
	}
	if r.Err != "" {
		return fmt.Sprintf("FAIL %s: %s", r.Name, r.Err)
	}
	return fmt.Sprintf("FAIL %s: expected %s got %s", r.Name, r.Expected, r.Actual)
}
