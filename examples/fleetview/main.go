// Command fleetview is an example one-shot consumer of the public AgentStatus
// roster and MCP interfaces. It verifies a roster locally, queries selected
// agents over signed HTTPS MCP sessions and prints a text table or JSON array.
// It never imports internal packages and performs no discovery beyond the
// roster and explicit address overrides.
package main

import (
	"bytes"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"runtime"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
)

const usageText = `Usage: fleetview --roster FILE (--anchor FILE | --prev FILE...) --key FILE --node ID
                 [--agent ID]... [--owner NODE]... [--state LIST] [--min-level N]
                 [--addr AGENT=HOST:PORT]... [--addr-file FILE] [--path /mcp]
                 [--cred auto|none|ID] [--scope-table FILE] [--skew 60s]
                 [--timeout 5s] [--parallel 8] [--json] [--include-sensitive]
                 [--watch]
`

type listFlag struct {
	values []string
	split  bool
}

func (f *listFlag) String() string { return strings.Join(f.values, ",") }

func (f *listFlag) Set(v string) error {
	if f.split {
		for _, part := range strings.Split(v, ",") {
			part = strings.TrimSpace(part)
			if part != "" {
				f.values = append(f.values, part)
			}
		}
		return nil
	}
	if v != "" {
		f.values = append(f.values, v)
	}
	return nil
}

type options struct {
	rosterPath       string
	anchorPath       string
	prevPaths        []string
	keyPath          string
	nodeID           string
	agentIDs         []string
	owners           []string
	states           []string
	minLevel         int
	minLevelSet      bool
	cliAddrs         map[string]string
	addrFile         string
	path             string
	cred             string
	scopeTablePath   string
	skew             time.Duration
	timeout          time.Duration
	parallel         int
	jsonOutput       bool
	includeSensitive bool
	watch            bool
}

type usageError struct {
	msg     string
	printed bool
}

func (e *usageError) Error() string { return e.msg }

type localError struct {
	code    string
	message string
}

func (e *localError) Error() string {
	if e.code == "" {
		return e.message
	}
	if e.message == "" {
		return e.code
	}
	return e.code + ": " + e.message
}

func localErr(code, message string) *localError {
	return &localError{code: code, message: message}
}

func main() {
	os.Exit(run(os.Args[1:], os.Stdout, os.Stderr, time.Now))
}

func run(args []string, stdout, stderr io.Writer, now func() time.Time) int {
	opts, err := parseOptions(args, stderr)
	if err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return 0
		}
		var ue *usageError
		if errors.As(err, &ue) {
			if !ue.printed {
				fmt.Fprintf(stderr, "fleetview: usage: %s\n", ue.msg)
				printUsage(stderr)
			}
			return 2
		}
		fmt.Fprintf(stderr, "fleetview: %v\n", err)
		return 2
	}
	return execute(opts, stdout, stderr, now)
}

func printUsage(w io.Writer) {
	fmt.Fprint(w, usageText)
}

func parseOptions(args []string, stderr io.Writer) (*options, error) {
	opts := &options{cliAddrs: map[string]string{}}
	fs := flag.NewFlagSet("fleetview", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.Usage = func() { printUsage(stderr) }
	fs.StringVar(&opts.rosterPath, "roster", "", "verified roster file")
	fs.StringVar(&opts.anchorPath, "anchor", "", "anchor JSON file")
	var prev listFlag
	fs.Var(&prev, "prev", "previous roster file, oldest first; repeatable")
	fs.StringVar(&opts.keyPath, "key", "", "node private key file (ed25519-seed:)")
	fs.StringVar(&opts.nodeID, "node", "", "signing node id")
	var agents listFlag
	agents.split = true
	fs.Var(&agents, "agent", "agent id filter; repeatable")
	var owners listFlag
	owners.split = true
	fs.Var(&owners, "owner", "owning node id filter; repeatable")
	var states listFlag
	states.split = true
	fs.Var(&states, "state", "effective state filter, comma separated; repeatable")
	fs.IntVar(&opts.minLevel, "min-level", 0, "minimum reached level output filter")
	var addrs listFlag
	fs.Var(&addrs, "addr", "agent address override AGENT=HOST:PORT; repeatable")
	fs.StringVar(&opts.addrFile, "addr-file", "", "agent address override file")
	fs.StringVar(&opts.path, "path", "/mcp", "MCP endpoint path")
	fs.StringVar(&opts.cred, "cred", "auto", "credential selection: auto, none or ID")
	fs.StringVar(&opts.scopeTablePath, "scope-table", "", "scope-to-level JSON table file")
	fs.DurationVar(&opts.skew, "skew", 60*time.Second, "clock skew for roster and credential windows")
	fs.DurationVar(&opts.timeout, "timeout", 5*time.Second, "per-agent timeout")
	fs.IntVar(&opts.parallel, "parallel", 8, "maximum concurrent agent queries")
	fs.BoolVar(&opts.jsonOutput, "json", false, "emit JSON (array once, NDJSON with --watch)")
	fs.BoolVar(&opts.includeSensitive, "include-sensitive", false, "include the sensitive status block")
	fs.BoolVar(&opts.watch, "watch", false, "watch agents using status://self subscriptions")
	if err := fs.Parse(args); err != nil {
		if errors.Is(err, flag.ErrHelp) {
			return nil, err
		}
		return nil, &usageError{msg: err.Error(), printed: true}
	}
	if fs.NArg() != 0 {
		return nil, &usageError{msg: fmt.Sprintf("unexpected arguments: %s", strings.Join(fs.Args(), " "))}
	}
	fs.Visit(func(f *flag.Flag) {
		if f.Name == "min-level" {
			opts.minLevelSet = true
		}
	})
	opts.prevPaths = prev.values
	opts.agentIDs = agents.values
	opts.owners = owners.values
	opts.states = states.values
	if opts.rosterPath == "" {
		return nil, &usageError{msg: "--roster is required"}
	}
	if opts.keyPath == "" {
		return nil, &usageError{msg: "--key is required"}
	}
	if opts.nodeID == "" {
		return nil, &usageError{msg: "--node is required"}
	}
	if opts.anchorPath == "" && len(opts.prevPaths) == 0 {
		return nil, &usageError{msg: "--anchor or --prev is required"}
	}
	if opts.path == "" || opts.path[0] != '/' || strings.ContainsAny(opts.path, "?#\r\n") {
		return nil, &usageError{msg: "--path must start with / and contain no query or fragment"}
	}
	if opts.cred != "auto" && opts.cred != "none" && !roster.ValidCredentialID(opts.cred) {
		return nil, &usageError{msg: "--cred must be auto, none or a valid credential id"}
	}
	if opts.skew <= 0 {
		return nil, &usageError{msg: "--skew must be positive"}
	}
	if opts.timeout <= 0 {
		return nil, &usageError{msg: "--timeout must be positive"}
	}
	if opts.parallel <= 0 {
		return nil, &usageError{msg: "--parallel must be positive"}
	}
	if opts.minLevelSet && (opts.minLevel < 0 || opts.minLevel > 4) {
		return nil, &usageError{msg: "--min-level must be between 0 and 4"}
	}
	for _, state := range opts.states {
		if !validStateFilter(state) {
			return nil, &usageError{msg: fmt.Sprintf("unknown --state value %q", state)}
		}
	}
	for _, raw := range addrs.values {
		agentID, addr, err := parseAddrOverride(raw)
		if err != nil {
			return nil, &usageError{msg: err.Error()}
		}
		opts.cliAddrs[agentID] = addr
	}
	return opts, nil
}

var stateValues = map[string]bool{
	"unknown": true, "available": true, "busy": true, "stalled": true,
	"unresponsive": true, "unobserved": true, "gone": true,
}

func validStateFilter(s string) bool {
	return stateValues[strings.ToLower(strings.TrimSpace(s))]
}

func parseAddrOverride(raw string) (string, string, error) {
	idx := strings.IndexByte(raw, '=')
	if idx <= 0 || idx == len(raw)-1 {
		return "", "", errors.New("--addr must be AGENT=HOST:PORT")
	}
	agentID := strings.TrimSpace(raw[:idx])
	addr := strings.TrimSpace(raw[idx+1:])
	if !roster.ValidAgentID(agentID) {
		return "", "", fmt.Errorf("--addr agent id %q is invalid", agentID)
	}
	if _, _, ok := roster.ParseListenAddress(addr); !ok {
		return "", "", fmt.Errorf("--addr address %q is not a valid HOST:PORT", addr)
	}
	return agentID, addr, nil
}

func execute(opts *options, stdout, stderr io.Writer, now func() time.Time) int {
	snap, err := loadVerifiedRoster(opts, now())
	if err != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", err.Error())
		return 3
	}
	priv, err := loadKeyFile(opts.keyPath)
	if err != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", err.Error())
		return 3
	}
	if err := checkNodeKey(snap, opts.nodeID, priv); err != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", err.Error())
		return 3
	}
	scopeTable, err := loadScopeTable(opts.scopeTablePath)
	if err != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", err.Error())
		return 3
	}
	overrides, err := loadAddrOverrides(opts.addrFile, opts.cliAddrs)
	if err != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", err.Error())
		return 3
	}
	selected, err := selectAgents(snap, opts, overrides)
	if err != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", err.Error())
		return 3
	}
	if opts.watch && len(selected) > watchMaxAgents {
		fmt.Fprintf(stderr, "fleetview: --watch selection has %d agents; the limit is %d\n", len(selected), watchMaxAgents)
		return 2
	}
	if len(selected) == 0 {
		fmt.Fprintln(stderr, "fleetview: no agents selected")
		if opts.watch {
			return 0
		}
	}
	if opts.watch {
		return watchSelected(opts, snap, priv, scopeTable, selected, stdout, stderr, now)
	}
	stateSet := map[string]bool{}
	for _, s := range opts.states {
		stateSet[strings.ToLower(strings.TrimSpace(s))] = true
	}
	results := queryAgents(selected, snap, priv, opts, scopeTable, now)
	display := make([]agentResult, 0, len(results))
	for _, r := range results {
		if len(stateSet) > 0 && !stateSet[r.state] {
			continue
		}
		if opts.minLevelSet && (r.Level == nil || *r.Level < opts.minLevel) {
			continue
		}
		display = append(display, r)
	}
	if len(display) == 0 && len(results) > 0 {
		fmt.Fprintln(stderr, "fleetview: no agents matched output filters")
	}
	if opts.jsonOutput {
		if err := writeJSON(stdout, display); err != nil {
			fmt.Fprintf(stderr, "fleetview: %v\n", err)
			return 1
		}
	} else {
		if err := writeText(stdout, display); err != nil {
			fmt.Fprintf(stderr, "fleetview: %v\n", err)
			return 1
		}
	}
	for _, r := range results {
		if !r.Reachable || r.Level == nil || *r.Level < 1 {
			return 1
		}
	}
	return 0
}

func loadVerifiedRoster(opts *options, now time.Time) (*roster.Snapshot, *localError) {
	data, err := os.ReadFile(opts.rosterPath)
	if err != nil {
		return nil, localErr("io_error", "reading roster: "+err.Error())
	}
	var anchor *roster.Anchor
	var firstPrev []byte
	prevPaths := opts.prevPaths
	if opts.anchorPath != "" {
		anchorData, err := os.ReadFile(opts.anchorPath)
		if err != nil {
			return nil, localErr("io_error", "reading anchor: "+err.Error())
		}
		a, err := roster.ParseAnchor(anchorData)
		if err != nil {
			return nil, localErr("no_anchor", "anchor file is malformed")
		}
		anchor = a
	} else if len(prevPaths) > 0 {
		firstPrev, err = os.ReadFile(prevPaths[0])
		if err != nil {
			return nil, localErr("io_error", "reading previous roster: "+err.Error())
		}
		first, err := roster.ParseRoster(firstPrev)
		if err != nil {
			return nil, rosterLocalError(err, "previous roster refused")
		}
		anchor = &roster.Anchor{
			Version: 1, Threshold: first.Threshold,
			SigningKeys: append([]roster.SigningKey(nil), first.SigningKeys...),
		}
	}
	verifier := roster.NewVerifier(anchor, opts.skew, nil)
	verifier.Now = func() time.Time { return now.UTC() }
	if opts.anchorPath == "" && len(prevPaths) > 0 {
		if _, err := verifier.AcceptHistorical(firstPrev); err != nil {
			return nil, rosterLocalError(err, "previous roster refused")
		}
		prevPaths = prevPaths[1:]
	}
	for _, p := range prevPaths {
		pd, err := os.ReadFile(p)
		if err != nil {
			return nil, localErr("io_error", "reading previous roster: "+err.Error())
		}
		if _, err := verifier.AcceptHistorical(pd); err != nil {
			return nil, rosterLocalError(err, "previous roster refused")
		}
	}
	snap, err := verifier.Accept(data)
	if err != nil {
		return nil, rosterLocalError(err, "roster refused")
	}
	return snap, nil
}

func rosterLocalError(err error, fallback string) *localError {
	var re *roster.Error
	if errors.As(err, &re) {
		msg := re.Message
		if msg == "" {
			msg = fallback
		}
		return &localError{code: re.Code, message: msg}
	}
	code := roster.ErrorCode(err)
	if code == "" {
		code = "invalid_roster"
	}
	return &localError{code: code, message: fallback}
}

func loadKeyFile(path string) (ed25519.PrivateKey, *localError) {
	f, err := os.Open(path)
	if err != nil {
		return nil, localErr("io_error", "reading key file: "+err.Error())
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, localErr("io_error", "reading key file: "+err.Error())
	}
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, localErr("unsafe_key_permissions", "private key file must be mode 0600")
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return nil, localErr("io_error", "reading key file: "+err.Error())
	}
	priv, err := roster.ParsePrivateKeyFile(data)
	if err != nil {
		return nil, localErr("invalid_key", err.Error())
	}
	return priv, nil
}

func checkNodeKey(snap *roster.Snapshot, nodeID string, priv ed25519.PrivateKey) *localError {
	node, ok := snap.NodeByID(nodeID)
	if !ok {
		return localErr("node_key_mismatch", fmt.Sprintf("node %q is not in the roster", nodeID))
	}
	pub := priv.Public().(ed25519.PublicKey)
	if node.Key != roster.PublicKeyText(pub) {
		return localErr("node_key_mismatch", fmt.Sprintf("node %q key does not match the key file", nodeID))
	}
	return nil
}

func loadScopeTable(path string) (map[string]int, *localError) {
	table := map[string]int{"observe": 1, "read": 2, "operate": 3, "hold": 4}
	if path == "" {
		return table, nil
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, localErr("io_error", "reading scope table: "+err.Error())
	}
	var raw map[string]json.RawMessage
	if err := json.Unmarshal(data, &raw); err != nil {
		return nil, localErr("invalid_scope_table", "scope table must be a JSON object")
	}
	var parsed map[string]int
	if st, ok := raw["scope_table"]; ok && len(raw) == 1 {
		if err := json.Unmarshal(st, &parsed); err != nil {
			return nil, localErr("invalid_scope_table", "scope_table must map scope names to levels")
		}
	} else {
		if err := json.Unmarshal(data, &parsed); err != nil {
			return nil, localErr("invalid_scope_table", "scope table must map scope names to levels")
		}
	}
	if parsed == nil {
		parsed = map[string]int{}
	}
	for scope, level := range parsed {
		if !roster.ValidScope(scope) {
			return nil, localErr("invalid_scope_table", fmt.Sprintf("invalid scope name %q", scope))
		}
		if level < 0 || level > 4 {
			return nil, localErr("invalid_scope_table", fmt.Sprintf("scope %q level must be 0..4", scope))
		}
	}
	return parsed, nil
}

func loadAddrOverrides(path string, cli map[string]string) (map[string]string, *localError) {
	out := map[string]string{}
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, localErr("io_error", "reading addr file: "+err.Error())
		}
		trimmed := bytes.TrimSpace(data)
		if len(trimmed) > 0 && trimmed[0] == '{' {
			var m map[string]string
			if err := json.Unmarshal(trimmed, &m); err != nil {
				return nil, localErr("invalid_addr_file", "addr file JSON must map agent ids to addresses")
			}
			for agentID, addr := range m {
				if !roster.ValidAgentID(agentID) {
					return nil, localErr("invalid_addr_file", fmt.Sprintf("invalid agent id %q", agentID))
				}
				if _, _, ok := roster.ParseListenAddress(strings.TrimSpace(addr)); !ok {
					return nil, localErr("invalid_addr_file", fmt.Sprintf("invalid address %q for %q", addr, agentID))
				}
				out[agentID] = strings.TrimSpace(addr)
			}
		} else {
			for _, line := range strings.Split(string(data), "\n") {
				line = strings.TrimSpace(line)
				if line == "" || strings.HasPrefix(line, "#") {
					continue
				}
				idx := strings.IndexByte(line, '=')
				if idx <= 0 || idx == len(line)-1 {
					return nil, localErr("invalid_addr_file", fmt.Sprintf("invalid addr file line %q", line))
				}
				agentID := strings.TrimSpace(line[:idx])
				addr := strings.TrimSpace(line[idx+1:])
				if !roster.ValidAgentID(agentID) {
					return nil, localErr("invalid_addr_file", fmt.Sprintf("invalid agent id %q", agentID))
				}
				if _, _, ok := roster.ParseListenAddress(addr); !ok {
					return nil, localErr("invalid_addr_file", fmt.Sprintf("invalid address %q for %q", addr, agentID))
				}
				out[agentID] = addr
			}
		}
	}
	for agentID, addr := range cli {
		out[agentID] = addr
	}
	return out, nil
}

type selectedAgent struct {
	agentID    string
	nodeID     string
	address    string
	audience   string
	listenHost string
	pins       []string
	notBefore  time.Time
	issuedAt   time.Time
	notAfter   time.Time
}

func selectAgents(snap *roster.Snapshot, opts *options, overrides map[string]string) ([]selectedAgent, *localError) {
	agentFilter := map[string]bool{}
	for _, id := range opts.agentIDs {
		agentFilter[id] = true
	}
	ownerFilter := map[string]bool{}
	for _, id := range opts.owners {
		ownerFilter[id] = true
	}
	var out []selectedAgent
	for _, ag := range snap.Agents() {
		if len(agentFilter) > 0 && !agentFilter[ag.ID] {
			continue
		}
		if len(ownerFilter) > 0 && !ownerFilter[ag.Node] {
			continue
		}
		node, ok := snap.NodeByID(ag.Node)
		if !ok || !node.HasListen || node.Listen == "" {
			return nil, localErr("invalid_roster", fmt.Sprintf("agent %q owning node has no listen address", ag.ID))
		}
		host := roster.ListenHost(node.Listen)
		if host == "" {
			return nil, localErr("invalid_roster", fmt.Sprintf("node %q has an invalid listen address", node.ID))
		}
		address := node.Listen
		if override, ok := overrides[ag.ID]; ok {
			address = override
		}
		out = append(out, selectedAgent{
			agentID:    ag.ID,
			nodeID:     ag.Node,
			address:    address,
			audience:   ag.ID + "@" + host,
			listenHost: host,
			pins:       append([]string(nil), node.TLSSPKISHA256...),
			notBefore:  snap.NotBefore(),
			issuedAt:   snap.IssuedAt(),
			notAfter:   snap.NotAfter(),
		})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].agentID < out[j].agentID })
	return out, nil
}

type credCandidate struct {
	cred roster.Credential
	rank int
}

func credentialEligible(snap *roster.Snapshot, nodeID, agentID string, scopeTable map[string]int, cred roster.Credential, now time.Time, skew time.Duration) bool {
	if cred.Node != nodeID || !containsLine(cred.Agents, agentID) {
		return false
	}
	if _, revoked := snap.RevokedCredential(cred.ID); revoked {
		return false
	}
	if now.Add(skew).Before(cred.NotBefore) || !now.Add(-skew).Before(cred.NotAfter) {
		return false
	}
	level, ok := scopeTable[cred.Scope]
	if !ok {
		return false
	}
	if level == 4 {
		if !containsLine(cred.HolderFor, agentID) || !snap.AgentHolder(agentID, nodeID) {
			return false
		}
	}
	return true
}

func selectCredential(snap *roster.Snapshot, nodeID, agentID string, scopeTable map[string]int, includeSensitive bool, now time.Time, skew time.Duration, mode string) string {
	if mode == "none" {
		return ""
	}
	if mode != "auto" {
		cred, ok := snap.CredentialByID(mode)
		if !ok {
			return ""
		}
		if !credentialEligible(snap, nodeID, agentID, scopeTable, cred, now, skew) {
			return ""
		}
		return mode
	}
	var best *credCandidate
	for _, cred := range snap.Credentials() {
		if !credentialEligible(snap, nodeID, agentID, scopeTable, cred, now, skew) {
			continue
		}
		level := scopeTable[cred.Scope]
		rank := level
		if level == 4 && !includeSensitive {
			rank = 3
		}
		cand := credCandidate{cred: cred, rank: rank}
		if best == nil || betterCredential(cand, *best) {
			c := cand
			best = &c
		}
	}
	if best == nil {
		return ""
	}
	return best.cred.ID
}

func betterCredential(a, b credCandidate) bool {
	if a.rank != b.rank {
		return a.rank > b.rank
	}
	if !a.cred.NotAfter.Equal(b.cred.NotAfter) {
		return a.cred.NotAfter.After(b.cred.NotAfter)
	}
	return a.cred.ID < b.cred.ID
}

func containsLine(list []string, value string) bool {
	for _, s := range list {
		if s == value {
			return true
		}
	}
	return false
}

func queryAgents(selected []selectedAgent, snap *roster.Snapshot, priv ed25519.PrivateKey, opts *options, scopeTable map[string]int, nowFn func() time.Time) []agentResult {
	results := make([]agentResult, len(selected))
	sem := make(chan struct{}, opts.parallel)
	var wg sync.WaitGroup
	for i := range selected {
		wg.Add(1)
		sem <- struct{}{}
		go func(idx int, sa selectedAgent) {
			defer wg.Done()
			defer func() { <-sem }()
			selectForAgent := func(at time.Time) string {
				return selectCredential(snap, opts.nodeID, sa.agentID, scopeTable, opts.includeSensitive, at.UTC(), opts.skew, opts.cred)
			}
			initial := selectForAgent(nowFn())
			results[idx] = queryAgentWithSelector(sa, priv, opts, selectForAgent, initial, nowFn)
		}(i, selected[i])
	}
	wg.Wait()
	sort.Slice(results, func(i, j int) bool { return results[i].AgentID < results[j].AgentID })
	return results
}
