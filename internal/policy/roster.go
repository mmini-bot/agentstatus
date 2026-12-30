package policy

import (
	"container/heap"
	"context"
	"crypto/ed25519"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
	"github.com/mmini-bot/agentstatus/rosterauth"
)

// authError is the unexported typed error returned by the roster provider for
// every request refusal. It wraps ErrUnauthenticated and carries the stable
// wire error code and HTTP status.
type authError struct {
	code       string
	status     int
	retryAfter int
	detail     string
}

func (e *authError) Error() string {
	if e == nil {
		return ""
	}
	if e.detail == "" {
		return e.code
	}
	return e.code + ": " + e.detail
}

func (e *authError) Unwrap() error { return ErrUnauthenticated }

// ErrorCode returns the stable wire error code.
func (e *authError) ErrorCode() string {
	if e == nil {
		return ""
	}
	return e.code
}

// HTTPStatus returns the HTTP status associated with the refusal.
func (e *authError) HTTPStatus() int {
	if e == nil {
		return http.StatusUnauthorized
	}
	return e.status
}

// RetryAfterSeconds returns the Retry-After value, or zero when absent.
func (e *authError) RetryAfterSeconds() int {
	if e == nil {
		return 0
	}
	return e.retryAfter
}

// AuthErrorInfo extracts the stable code, HTTP status and Retry-After value
// from a roster provider request error. ok is false for other errors.
func AuthErrorInfo(err error) (code string, status int, retryAfter int, ok bool) {
	var ae *authError
	if errors.As(err, &ae) {
		return ae.code, ae.status, ae.retryAfter, true
	}
	return "", 0, 0, false
}

// AuthErrorCode extracts the stable wire code from a roster provider error.
func AuthErrorCode(err error) (string, bool) {
	code, _, _, ok := AuthErrorInfo(err)
	return code, ok
}

// AuthErrorStatus extracts the HTTP status from a roster provider error.
func AuthErrorStatus(err error) int {
	_, status, _, ok := AuthErrorInfo(err)
	if !ok {
		return 0
	}
	return status
}

// AuthErrorRetryAfter extracts the Retry-After value in seconds.
func AuthErrorRetryAfter(err error) int {
	_, _, retry, ok := AuthErrorInfo(err)
	if !ok {
		return 0
	}
	return retry
}

// RosterConfig configures a roster-backed PolicyProvider.
type RosterConfig struct {
	Path       string
	AnchorPath string
	NodeID     string
	AgentID    string

	Skew       time.Duration
	ScopeTable map[string]Level
	// RoleBaseline maps role names to levels 0..3. Any level outside 0..3
	// (including 4) is a fatal bad_config error.
	RoleBaseline map[string]Level

	NonceCapacity        int
	NoncePerNodeCapacity int
	BodyLimit            int

	StartedAt time.Time
	Now       func() time.Time

	ForkStateFile string
	Logger        *slog.Logger

	// SuppressErrorCodes, when true, replaces specific 401 error codes with
	// "unauthorized" as allowed by section 4.8.
	SuppressErrorCodes bool
}

// DefaultScopeTable returns the default scope-to-level mapping from section
// 5.2.
func DefaultScopeTable() map[string]Level {
	return map[string]Level{
		"observe": LevelPresence,
		"read":    LevelProgress,
		"operate": LevelRuntime,
		"hold":    LevelHolder,
	}
}

// RosterProvider implements the roster-backed PolicyProvider.
type RosterProvider struct {
	cfg        RosterConfig
	logger     *slog.Logger
	nowFn      func() time.Time
	skew       time.Duration
	startedAt  time.Time
	scopeTable map[string]Level
	roleBase   map[string]Level
	nonceCap   int
	perNodeCap int
	bodyLimit  int

	mu         sync.Mutex
	verifier   *roster.Verifier
	anchorErr  error
	stateErr   error
	loadedOnce bool
	lastMod    time.Time
	lastSize   int64
	missing    bool

	retryPending   bool
	retryAt        time.Time
	retryClockBack bool
	lastAttemptAt  time.Time

	nonceMu sync.Mutex
	nonces  map[nonceKey]time.Time
	perNode map[string]int
	expiryQ nonceExpiryHeap

	changeGen  uint64
	changeWait chan struct{}
}

type nonceKey struct {
	node  string
	nonce string
}

type rosterAuthBinding struct {
	node    string
	aud     string
	cred    string
	key     string
	hasCred bool
	nonce   string
	snap    *roster.Snapshot
}

type nonceExpiry struct {
	key    nonceKey
	expiry time.Time
}

type nonceExpiryHeap []nonceExpiry

func (h nonceExpiryHeap) Len() int { return len(h) }
func (h nonceExpiryHeap) Less(i, j int) bool {
	return h[i].expiry.Before(h[j].expiry)
}
func (h nonceExpiryHeap) Swap(i, j int) { h[i], h[j] = h[j], h[i] }
func (h *nonceExpiryHeap) Push(x any) {
	*h = append(*h, x.(nonceExpiry))
}
func (h *nonceExpiryHeap) Pop() any {
	old := *h
	n := len(old)
	item := old[n-1]
	*h = old[:n-1]
	return item
}

// ErrRosterUnavailable reports that the configured roster could not be loaded
// or verified for an ownership check.
var ErrRosterUnavailable = errors.New("roster_unavailable")

// ErrRosterAgentNotOwned reports that the named agent is missing from the
// verified roster, owned by another node, or not backed by a node with a valid
// listen address.
var ErrRosterAgentNotOwned = errors.New("roster_agent_not_owned")

func loadVerifiedRosterForOwnership(cfg RosterConfig) (*roster.Snapshot, error) {
	unavailable := func(reason string) (*roster.Snapshot, error) {
		return nil, fmt.Errorf("%w: %s", ErrRosterUnavailable, reason)
	}
	if strings.TrimSpace(cfg.Path) == "" {
		return unavailable("roster path is required")
	}
	if strings.TrimSpace(cfg.AnchorPath) == "" {
		return unavailable("anchor path is required")
	}
	if !roster.ValidAgentID(cfg.AgentID) {
		return unavailable("agent id is missing or invalid")
	}
	if !roster.ValidNodeID(cfg.NodeID) {
		return unavailable("node id is missing or invalid")
	}
	skew := cfg.Skew
	if skew == 0 {
		skew = 60 * time.Second
	}
	if skew < time.Second || skew > 300*time.Second {
		return unavailable("skew must be between 1s and 300s")
	}
	anchorData, err := readRosterFileBounded(cfg.AnchorPath, roster.MaxFileSize)
	if err != nil {
		if errors.Is(err, errRosterFileTooLarge) {
			return unavailable("anchor file exceeds 8 MiB")
		}
		return unavailable("anchor file is unreadable")
	}
	anchor, err := roster.ParseAnchor(anchorData)
	if err != nil {
		return unavailable("anchor file is malformed")
	}
	data, err := readRosterFileBounded(cfg.Path, roster.MaxFileSize)
	if err != nil {
		if errors.Is(err, errRosterFileTooLarge) {
			return unavailable("roster file exceeds 8 MiB")
		}
		return unavailable("roster file is unreadable")
	}
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	nowFn := cfg.Now
	if nowFn == nil {
		nowFn = time.Now
	}
	verifier := roster.NewVerifier(anchor, skew, logger)
	verifier.Now = func() time.Time { return nowFn().UTC() }
	tmp := &RosterProvider{cfg: cfg, logger: logger, nowFn: cfg.Now}
	tmp.verifier = verifier
	if strings.TrimSpace(cfg.ForkStateFile) != "" {
		tmp.loadStateLocked()
	}
	prev := verifier.State()
	snap, err := verifier.Accept(data)
	if err != nil {
		cur := verifier.State()
		if cur.Forked != prev.Forked || cur.ForkSeq != prev.ForkSeq {
			if perr := tmp.persistForkLocked(); perr != nil {
				return unavailable("persisting roster fork state failed")
			}
		}
		return unavailable(err.Error())
	}
	if forked, _ := verifier.ForkState(); forked {
		return unavailable("roster fork state is active")
	}
	now := nowFn().UTC()
	if now.Add(skew).Before(snap.NotBefore()) || snap.IssuedAt().After(now.Add(skew)) {
		return unavailable("current roster is not yet valid")
	}
	if !now.Add(-skew).Before(snap.NotAfter()) {
		return unavailable("current roster has expired")
	}
	if err := tmp.persistAcceptedLocked(); err != nil {
		return unavailable("persisting roster state failed")
	}
	if err := tmp.persistForkLocked(); err != nil {
		return unavailable("persisting roster fork state failed")
	}
	return snap, nil
}

// CheckRosterAgentOwnership verifies the configured roster and anchor with the
// same skew, canonical, fork and validity checks as the endpoint roster
// provider, then requires cfg.AgentID to exist in the verified roster owned by
// cfg.NodeID with a valid listen address. It returns errors wrapping
// ErrRosterUnavailable or ErrRosterAgentNotOwned for supervisor control replies.
func CheckRosterAgentOwnership(cfg RosterConfig) error {
	_, _, err := ownedRosterAgentNode(cfg)
	return err
}

// RosterNodeListen returns the verified owning node's listen address for the
// configured agent after performing the same ownership checks.
func RosterNodeListen(cfg RosterConfig) (string, error) {
	_, node, err := ownedRosterAgentNode(cfg)
	if err != nil {
		return "", err
	}
	return node.Listen, nil
}

func ownedRosterAgentNode(cfg RosterConfig) (roster.Agent, roster.Node, error) {
	snap, err := loadVerifiedRosterForOwnership(cfg)
	if err != nil {
		return roster.Agent{}, roster.Node{}, err
	}
	notOwned := func(reason string) (roster.Agent, roster.Node, error) {
		return roster.Agent{}, roster.Node{}, fmt.Errorf("%w: %s", ErrRosterAgentNotOwned, reason)
	}
	agent, ok := snap.AgentByID(cfg.AgentID)
	if !ok {
		return notOwned("agent is not in the roster")
	}
	if agent.Node != cfg.NodeID {
		return notOwned("agent owner does not match configured node id")
	}
	node, ok := snap.NodeByID(agent.Node)
	if !ok || !node.HasListen || roster.ListenHost(node.Listen) == "" {
		return notOwned("owned node has no valid listen address")
	}
	return agent, node, nil
}

// NewRosterProvider validates cfg, loads the anchor and makes a first attempt
// to load the roster file.
//
// A fatal configuration error (bad_config, including a role mapped to level 4)
// returns a nil provider and a typed roster error so the endpoint refuses to
// start. A missing or malformed anchor or an initially unreadable/invalid
// roster returns a usable fail-closed provider together with an error; the
// provider keeps retrying and recovers when a valid file appears.
func NewRosterProvider(cfg RosterConfig) (*RosterProvider, error) {
	logger := cfg.Logger
	if logger == nil {
		logger = slog.Default()
	}
	p := &RosterProvider{
		cfg:        cfg,
		logger:     logger,
		nowFn:      cfg.Now,
		nonces:     make(map[nonceKey]time.Time),
		perNode:    make(map[string]int),
		changeWait: make(chan struct{}),
	}
	if p.nowFn == nil {
		p.nowFn = time.Now
	}
	if err := p.validateConfig(); err != nil {
		return nil, err
	}
	if cfg.Skew == 0 {
		p.skew = 60 * time.Second
	} else {
		p.skew = cfg.Skew
	}
	if cfg.NonceCapacity == 0 {
		p.nonceCap = 65536
	} else {
		p.nonceCap = cfg.NonceCapacity
	}
	if cfg.NoncePerNodeCapacity == 0 {
		p.perNodeCap = 4096
	} else {
		p.perNodeCap = cfg.NoncePerNodeCapacity
	}
	if cfg.BodyLimit == 0 {
		p.bodyLimit = 1 << 20
	} else {
		p.bodyLimit = cfg.BodyLimit
	}
	if !cfg.StartedAt.IsZero() {
		p.startedAt = cfg.StartedAt.UTC()
	} else {
		p.startedAt = p.now().UTC()
	}
	p.scopeTable = make(map[string]Level)
	if cfg.ScopeTable == nil {
		for k, v := range DefaultScopeTable() {
			p.scopeTable[k] = v
		}
	} else {
		for k, v := range cfg.ScopeTable {
			p.scopeTable[k] = v
		}
	}
	p.roleBase = make(map[string]Level)
	for k, v := range cfg.RoleBaseline {
		p.roleBase[k] = v
	}

	var anchor *roster.Anchor
	if strings.TrimSpace(cfg.AnchorPath) != "" {
		data, err := readRosterFileBounded(cfg.AnchorPath, roster.MaxFileSize)
		if err != nil {
			p.anchorErr = roster.NewError(roster.CodeNoAnchor, "reading anchor file failed")
			logger.Error("roster anchor unavailable; callers fail closed to level 0", "error", err)
		} else {
			a, err := roster.ParseAnchor(data)
			if err != nil {
				p.anchorErr = roster.NewError(roster.CodeNoAnchor, "anchor file is malformed")
				logger.Error("roster anchor malformed; callers fail closed to level 0",
					"code", roster.ErrorCode(err))
			} else {
				anchor = a
			}
		}
	} else {
		p.anchorErr = roster.NewError(roster.CodeNoAnchor, "anchor file path is not configured")
		logger.Error("roster anchor path is not configured; callers fail closed to level 0")
	}

	p.verifier = roster.NewVerifier(anchor, p.skew, logger)
	p.verifier.Now = func() time.Time { return p.now().UTC() }
	if p.anchorErr != nil {
		// Keep the verifier's anchor nil so acceptance fails closed.
		p.verifier.Anchor = nil
	}
	p.loadStateLocked()

	p.mu.Lock()
	loadErr := p.reloadLocked(true)
	p.mu.Unlock()
	if loadErr != nil {
		logger.Error("initial roster unavailable or refused; callers fail closed to level 0",
			"code", roster.ErrorCode(loadErr))
		if p.anchorErr != nil {
			return p, p.anchorErr
		}
		if p.verifier.CurrentSnapshot() == nil || p.stateErr != nil {
			return p, loadErr
		}
		logger.Warn("restored roster state kept after initial roster candidate refusal",
			"code", roster.ErrorCode(loadErr))
	}
	return p, nil
}

func (p *RosterProvider) notifyChangeLocked() {
	p.changeGen++
	if p.changeWait != nil {
		close(p.changeWait)
	}
	p.changeWait = make(chan struct{})
}

// Changes implements PolicyChanges. The generation increases on every
// accepted roster install and every fork-state transition.
func (p *RosterProvider) Changes() (uint64, <-chan struct{}) {
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.changeWait == nil {
		p.changeWait = make(chan struct{})
	}
	return p.changeGen, p.changeWait
}

// Capabilities declares explicit roster backend behavior to the transport.
func (p *RosterProvider) Capabilities() Capabilities {
	return Capabilities{
		Roster:                        true,
		AuthoritativeCredentialWindow: true,
		RequireNonZeroLevel:           true,
		MaxBodyBytes:                  p.MaxBodyBytes(),
	}
}

func (p *RosterProvider) validateConfig() error {
	if strings.TrimSpace(p.cfg.Path) == "" {
		return roster.NewError(roster.CodeBadConfig, "roster path is required")
	}
	if !roster.ValidNodeID(p.cfg.NodeID) {
		return roster.NewError(roster.CodeBadConfig, "node id is missing or invalid")
	}
	if !roster.ValidAgentID(p.cfg.AgentID) {
		return roster.NewError(roster.CodeBadConfig, "agent id is missing or invalid")
	}
	if p.cfg.Skew != 0 && (p.cfg.Skew < time.Second || p.cfg.Skew > 300*time.Second) {
		return roster.NewError(roster.CodeBadConfig, "skew must be between 1s and 300s")
	}
	if p.cfg.NonceCapacity < 0 {
		return roster.NewError(roster.CodeBadConfig, "nonce capacity must not be negative")
	}
	if p.cfg.NoncePerNodeCapacity < 0 {
		return roster.NewError(roster.CodeBadConfig, "per-node nonce capacity must not be negative")
	}
	if p.cfg.BodyLimit < 0 {
		return roster.NewError(roster.CodeBadConfig, "body limit must not be negative")
	}
	if p.cfg.ScopeTable != nil {
		for name, level := range p.cfg.ScopeTable {
			if !roster.ValidScope(name) {
				return roster.NewError(roster.CodeBadConfig, "invalid scope name in scope table")
			}
			if !level.Valid() {
				return roster.NewError(roster.CodeBadConfig, "scope table level out of range 0..4")
			}
		}
	}
	for role, level := range p.cfg.RoleBaseline {
		if !roster.ValidRole(role) {
			return roster.NewError(roster.CodeBadConfig, "invalid role name in role baseline")
		}
		if !level.Valid() || level > LevelRuntime {
			return roster.NewError(roster.CodeBadConfig, "role baseline maps to a level above 3")
		}
	}
	if p.cfg.BodyLimit > 64<<20 {
		return roster.NewError(roster.CodeBadConfig, "body limit is unreasonably large")
	}
	return nil
}

func (p *RosterProvider) now() time.Time {
	if p.nowFn != nil {
		return p.nowFn().UTC()
	}
	return time.Now().UTC()
}

func (p *RosterProvider) makeAuthError(code string, status, retryAfter int, detail string) *authError {
	outCode := code
	if p != nil && p.cfg.SuppressErrorCodes && status == http.StatusUnauthorized {
		outCode = "unauthorized"
	}
	return &authError{code: outCode, status: status, retryAfter: retryAfter, detail: detail}
}

func (p *RosterProvider) maybeSuppress(err *authError) *authError {
	if err == nil || p == nil || !p.cfg.SuppressErrorCodes {
		return err
	}
	if err.status == http.StatusUnauthorized {
		return p.makeAuthError("unauthorized", err.status, err.retryAfter, err.detail)
	}
	return err
}

// Path returns the configured roster file path.
func (p *RosterProvider) Path() string {
	if p == nil {
		return ""
	}
	return p.cfg.Path
}

// MaxBodyBytes returns the configured request body buffer limit.
func (p *RosterProvider) MaxBodyBytes() int {
	if p == nil || p.bodyLimit <= 0 {
		return 1 << 20
	}
	return p.bodyLimit
}

// CurrentSnapshot returns the current usable roster snapshot after freshness
// and fork checks. It returns an error when no usable snapshot is available.
// Callers can use it as a roster-aware pinning.SnapshotSource.
func (p *RosterProvider) CurrentSnapshot() (*roster.Snapshot, error) {
	snap, aerr := p.validSnapshot()
	if aerr != nil {
		return nil, roster.NewError(aerr.code, aerr.detail)
	}
	return snap, nil
}

// ExpectedAudience returns the expected audience string <agent_id>@<host>
// built from the current roster, or the empty string when it cannot be built.
func (p *RosterProvider) ExpectedAudience() string {
	if p == nil {
		return ""
	}
	if err := p.ensureFresh(); err != nil {
		return ""
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	snap := p.verifier.CurrentSnapshot()
	if snap == nil {
		return ""
	}
	aud, aerr := p.expectedAudienceFromSnapshot(snap)
	if aerr != nil {
		return ""
	}
	return aud
}

func (p *RosterProvider) expectedAudienceFromSnapshot(snap *roster.Snapshot) (string, *authError) {
	ag, ok := snap.AgentByID(p.cfg.AgentID)
	if !ok {
		return "", p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "configured agent is not in the roster")
	}
	if ag.Node != p.cfg.NodeID {
		return "", p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "agent owner does not match configured node id")
	}
	node, ok := snap.NodeByID(ag.Node)
	if !ok || !node.HasListen {
		return "", p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "agent owner has no listen address")
	}
	host := roster.ListenHost(node.Listen)
	if host == "" {
		return "", p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "agent owner listen address is invalid")
	}
	return p.cfg.AgentID + "@" + host, nil
}

// Reload forces a fresh read of the roster file. On refusal the previous
// current roster is kept, except that a fork enters persistent fork state.
func (p *RosterProvider) Reload() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	err := p.reloadLocked(true)
	p.mu.Unlock()
	if err != nil {
		p.logger.Error("roster reload refused; previous roster kept when valid",
			"code", roster.ErrorCode(err))
	} else {
		p.logger.Info("roster file reloaded", "path", p.cfg.Path)
	}
	return err
}

func (p *RosterProvider) ensureFresh() error {
	if p == nil {
		return nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	info, err := probeRosterFileBounded(p.cfg.Path)
	if err != nil {
		if !p.missing {
			p.missing = true
			p.logger.Error("roster file unavailable; keeping current roster for chaining",
				"code", roster.CodeIOError)
		}
		if isRosterFilePoolFailure(err) {
			return err
		}
		return nil
	}
	sameFile := !p.missing && p.loadedOnce && info.ModTime().Equal(p.lastMod) && info.Size() == p.lastSize
	if sameFile && !p.shouldRetryLocked(p.now()) {
		return nil
	}
	if err := p.reloadLocked(true); err != nil {
		p.logger.Warn("roster candidate refused; previous roster kept when valid",
			"code", roster.ErrorCode(err))
		if isRosterFilePoolFailure(err) {
			return err
		}
	}
	return nil
}

func isRosterFilePoolFailure(err error) bool {
	return errors.Is(err, errRosterFileReadBusy) || errors.Is(err, errRosterFileTimeout)
}

func (p *RosterProvider) reloadLocked(force bool) error {
	info, err := probeRosterFileBounded(p.cfg.Path)
	if err != nil {
		p.missing = true
		rerr := roster.NewError(roster.CodeIOError, "roster file is unreadable")
		if isRosterFilePoolFailure(err) {
			return fmt.Errorf("%w: %w", rerr, err)
		}
		return rerr
	}
	if info.Size() > roster.MaxFileSize {
		p.lastMod = info.ModTime()
		p.lastSize = info.Size()
		p.loadedOnce = true
		p.missing = false
		p.clearRetryLocked()
		return roster.NewError(roster.CodeTooLarge, "roster file exceeds 8 MiB")
	}
	if !force && !p.missing && p.loadedOnce && info.ModTime().Equal(p.lastMod) && info.Size() == p.lastSize {
		return nil
	}
	data, err := readRosterFileBounded(p.cfg.Path, roster.MaxFileSize)
	if err != nil {
		if errors.Is(err, errRosterFileTooLarge) {
			p.lastMod = info.ModTime()
			p.lastSize = info.Size()
			p.loadedOnce = true
			p.missing = false
			p.clearRetryLocked()
			return roster.NewError(roster.CodeTooLarge, "roster file exceeds 8 MiB")
		}
		p.missing = true
		rerr := roster.NewError(roster.CodeIOError, "roster file is unreadable")
		if isRosterFilePoolFailure(err) {
			return fmt.Errorf("%w: %w", rerr, err)
		}
		return rerr
	}
	p.lastMod = info.ModTime()
	p.lastSize = info.Size()
	p.loadedOnce = true
	p.missing = false
	prev := p.verifier.State()
	if _, err := p.verifier.Accept(data); err != nil {
		cur := p.verifier.State()
		forkChanged := cur.Forked != prev.Forked || cur.ForkSeq != prev.ForkSeq
		if forkChanged {
			if perr := p.persistForkLocked(); perr != nil {
				p.logger.Error("persisting roster fork state failed; failing closed", "error", perr)
				p.stateErr = roster.NewError(roster.CodeIOError, "persisting roster fork state failed")
			}
		}
		p.noteAcceptFailureLocked(data, err)
		if forkChanged {
			p.notifyChangeLocked()
		}
		return err
	}
	if err := p.persistAcceptedLocked(); err != nil {
		p.verifier.RestoreState(prev)
		p.logger.Error("persisting accepted roster state failed; candidate refused", "error", err)
		p.stateErr = roster.NewError(roster.CodeIOError, "persisting accepted roster state failed")
		return p.stateErr
	}
	if err := p.persistForkLocked(); err != nil {
		p.logger.Error("persisting roster fork state failed; failing closed", "error", err)
		p.stateErr = roster.NewError(roster.CodeIOError, "persisting roster fork state failed")
	} else {
		p.stateErr = nil
	}
	p.clearRetryLocked()
	p.notifyChangeLocked()
	return nil
}

type forkStateWire struct {
	Version int   `json:"version"`
	ForkSeq int64 `json:"fork_seq"`
}

type acceptedStateWire struct {
	Version    int                  `json:"version"`
	Current    []byte               `json:"current_roster"`
	CredExpiry map[string]time.Time `json:"credential_expiry,omitempty"`
}

func acceptedStatePath(path string) string {
	return path + ".state"
}

func (p *RosterProvider) clearRetryLocked() {
	p.retryPending = false
	p.retryAt = time.Time{}
	p.retryClockBack = false
}

func (p *RosterProvider) shouldRetryLocked(now time.Time) bool {
	if p.stateErr != nil {
		return true
	}
	if p.retryPending && !now.Before(p.retryAt) {
		return true
	}
	if p.retryClockBack && now.Before(p.lastAttemptAt) {
		return true
	}
	return false
}

func (p *RosterProvider) noteAcceptFailureLocked(data []byte, err error) {
	p.clearRetryLocked()
	now := p.now()
	p.lastAttemptAt = now
	switch roster.ErrorCode(err) {
	case roster.CodeNotYetValid:
		r, perr := roster.ParseRoster(data)
		if perr != nil {
			return
		}
		eligible := r.NotBefore
		if r.IssuedAt.After(eligible) {
			eligible = r.IssuedAt
		}
		at := eligible.Add(-p.skew)
		if at.Before(now) {
			at = now
		}
		p.retryPending = true
		p.retryAt = at
	case roster.CodeExpired:
		// An expired candidate can only become valid again if the clock moves
		// backwards.
		p.retryClockBack = true
	case roster.CodeRevocationDropped:
		r, perr := roster.ParseRoster(data)
		if perr != nil {
			return
		}
		cur := p.verifier.CurrentSnapshot()
		if cur == nil {
			return
		}
		candKeys := make(map[string]int64, len(r.RevokedKeys))
		for _, rk := range r.RevokedKeys {
			candKeys[rk.Key] = rk.Seq
		}
		for _, rk := range cur.RevokedKeys() {
			seq, ok := candKeys[rk.Key]
			if !ok || seq != rk.Seq {
				return
			}
		}
		candCreds := make(map[string]int64, len(r.RevokedCredentials))
		for _, rc := range r.RevokedCredentials {
			candCreds[rc.ID] = rc.Seq
		}
		var maxAt time.Time
		dropped := false
		for _, rc := range cur.RevokedCredentials() {
			seq, ok := candCreds[rc.ID]
			if ok {
				if seq != rc.Seq {
					return
				}
				continue
			}
			dropped = true
			last, seen := p.verifier.CredentialLastNotAfter(rc.ID)
			if !seen {
				return
			}
			at := last.Add(2*p.skew + time.Nanosecond)
			if at.After(maxAt) {
				maxAt = at
			}
		}
		if dropped {
			if maxAt.Before(now) {
				maxAt = now
			}
			p.retryPending = true
			p.retryAt = maxAt
		}
	}
}

func (p *RosterProvider) loadStateLocked() {
	path := strings.TrimSpace(p.cfg.ForkStateFile)
	if path == "" {
		return
	}
	const stateReadMax = 2 * roster.MaxFileSize
	fail := func(reason string, err error) {
		if err != nil {
			p.logger.Warn(reason+"; failing closed", "error", err)
		} else {
			p.logger.Warn(reason + "; failing closed")
		}
		p.verifier.RestoreForkState(roster.MaxSequence)
	}
	statePath := acceptedStatePath(path)
	data, err := readRosterFileBounded(statePath, stateReadMax)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fail("unreadable roster verification state", err)
			return
		}
	} else {
		var st acceptedStateWire
		if err := json.Unmarshal(data, &st); err != nil || st.Version != 1 || len(st.Current) == 0 {
			fail("malformed roster verification state", err)
			return
		}
		if err := p.verifier.RestoreCurrent(st.Current, st.CredExpiry); err != nil {
			fail("invalid persisted roster verification state", err)
			return
		}
	}
	data, err = readRosterFileBounded(path, stateReadMax)
	if err != nil {
		if !errors.Is(err, os.ErrNotExist) {
			fail("unreadable roster fork state", err)
		}
		return
	}
	var st forkStateWire
	if err := json.Unmarshal(data, &st); err != nil || st.Version != 1 || st.ForkSeq < 1 || st.ForkSeq > roster.MaxSequence {
		fail("malformed roster fork state", nil)
		return
	}
	if cur := p.verifier.CurrentSnapshot(); cur != nil && cur.Seq() > st.ForkSeq {
		_ = os.Remove(path)
		return
	}
	p.verifier.RestoreForkState(st.ForkSeq)
}

func (p *RosterProvider) persistAcceptedLocked() error {
	path := strings.TrimSpace(p.cfg.ForkStateFile)
	if path == "" {
		return nil
	}
	cur := p.verifier.CurrentSnapshot()
	if cur == nil {
		return nil
	}
	st := p.verifier.State()
	data, err := json.Marshal(acceptedStateWire{
		Version:    1,
		Current:    cur.Raw(),
		CredExpiry: st.CredExpiry,
	})
	if err != nil {
		return err
	}
	return writeAtomicFile0600(acceptedStatePath(path), data)
}

func (p *RosterProvider) persistForkLocked() error {
	path := strings.TrimSpace(p.cfg.ForkStateFile)
	if path == "" {
		return nil
	}
	forked, seq := p.verifier.ForkState()
	if !forked {
		if err := os.Remove(path); err != nil && !errors.Is(err, os.ErrNotExist) {
			p.logger.Error("removing roster fork state failed", "error", err)
		}
		return nil
	}
	data, err := json.Marshal(forkStateWire{Version: 1, ForkSeq: seq})
	if err != nil {
		return err
	}
	return writeAtomicFile0600(path, data)
}

func writeAtomicFile0600(path string, data []byte) error {
	dir := filepath.Dir(path)
	tmp, err := os.CreateTemp(dir, "."+filepath.Base(path)+".tmp-*")
	if err != nil {
		return err
	}
	tmpName := tmp.Name()
	defer func() { _ = os.Remove(tmpName) }()
	if err := tmp.Chmod(0o600); err != nil {
		_ = tmp.Close()
		return err
	}
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	return os.Rename(tmpName, path)
}

func (p *RosterProvider) validSnapshot() (*roster.Snapshot, *authError) {
	return p.validSnapshotAt(p.now())
}

func (p *RosterProvider) validSnapshotAt(now time.Time) (*roster.Snapshot, *authError) {
	freshErr := p.ensureFresh()
	p.mu.Lock()
	defer p.mu.Unlock()
	if p.anchorErr != nil {
		return nil, p.makeAuthError(roster.CodeNoAnchor, http.StatusUnauthorized, 0, "no valid anchor configured")
	}
	if p.stateErr != nil {
		return nil, p.makeAuthError(roster.CodeIOError, http.StatusUnauthorized, 0, "roster state persistence failed")
	}
	if freshErr != nil {
		return nil, p.makeAuthError(roster.CodeIOError, http.StatusUnauthorized, 0, "roster file freshness check failed")
	}
	snap := p.verifier.CurrentSnapshot()
	if snap == nil {
		return nil, p.makeAuthError(roster.CodeNoRoster, http.StatusUnauthorized, 0, "no roster has been accepted")
	}
	now = now.UTC()
	if now.Add(p.skew).Before(snap.NotBefore()) || snap.IssuedAt().After(now.Add(p.skew)) {
		return nil, p.makeAuthError(roster.CodeRosterNotYetValid, http.StatusUnauthorized, 0, "current roster is not yet valid")
	}
	if !now.Add(-p.skew).Before(snap.NotAfter()) {
		return nil, p.makeAuthError(roster.CodeRosterExpired, http.StatusUnauthorized, 0, "current roster has expired")
	}
	if forked, _ := p.verifier.ForkState(); forked {
		return nil, p.makeAuthError(roster.CodeRosterFork, http.StatusUnauthorized, 0, "roster fork state is active")
	}
	return snap, nil
}

type parsedAuthHeader struct {
	v       string
	node    string
	aud     string
	ts      string
	nonce   string
	cred    string
	sig     string
	hasCred bool
}

func parseAuthHeaderValue(value string) (parsedAuthHeader, *authError) {
	var out parsedAuthHeader
	members := make(map[string]string)
	for _, part := range strings.Split(value, ";") {
		part = strings.Trim(part, " \t")
		if part == "" {
			continue
		}
		idx := strings.IndexByte(part, '=')
		if idx < 0 {
			return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "header part has no equals sign"}
		}
		name := strings.Trim(part[:idx], " \t")
		val := strings.Trim(part[idx+1:], " \t")
		if name == "" {
			return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "empty member name"}
		}
		if _, dup := members[name]; dup {
			return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "duplicate member"}
		}
		members[name] = val
	}
	for _, req := range []string{"v", "node", "aud", "ts", "nonce", "sig"} {
		if _, ok := members[req]; !ok {
			return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "missing required member"}
		}
	}
	out.v = members["v"]
	out.node = members["node"]
	out.aud = members["aud"]
	out.ts = members["ts"]
	out.nonce = members["nonce"]
	out.sig = members["sig"]
	if cred, ok := members["cred"]; ok {
		out.hasCred = true
		if cred == "" {
			return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "empty credential"}
		}
		if !roster.ValidCredentialID(cred) {
			return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "invalid credential"}
		}
		out.cred = cred
	}
	if !roster.ValidNonce(out.nonce) {
		return out, &authError{code: "malformed_auth", status: http.StatusUnauthorized, detail: "invalid nonce"}
	}
	return out, nil
}

func authHeaderValues(h http.Header) []string {
	var vals []string
	for k, vs := range h {
		if strings.EqualFold(k, "AgentStatus-Auth") {
			vals = append(vals, vs...)
		}
	}
	return vals
}

// Authenticate verifies the AgentStatus-Auth header, request signature,
// timestamp, startup guard, body size and nonce cache. It binds the parsed
// audience and credential into the returned Principal for Authorize.
func (p *RosterProvider) Authenticate(ctx context.Context, r *Request) (Principal, error) {
	if r == nil {
		return Principal{}, p.makeAuthError("missing_auth", http.StatusUnauthorized, 0, "nil request")
	}
	_ = ctx
	vals := authHeaderValues(r.Headers)
	if len(vals) == 0 {
		return Principal{}, p.makeAuthError("missing_auth", http.StatusUnauthorized, 0, "AgentStatus-Auth header is missing")
	}
	if len(vals) > 1 {
		return Principal{}, p.makeAuthError("malformed_auth", http.StatusUnauthorized, 0, "AgentStatus-Auth appears more than once")
	}
	if len(vals[0]) > 1024 {
		return Principal{}, p.makeAuthError("malformed_auth", http.StatusUnauthorized, 0, "AgentStatus-Auth is longer than 1024 bytes")
	}
	parsed, aerr := parseAuthHeaderValue(vals[0])
	if aerr != nil {
		return Principal{}, p.maybeSuppress(aerr)
	}
	if parsed.v != "1" {
		return Principal{}, p.makeAuthError("unsupported_version", http.StatusUnauthorized, 0, "unsupported header version")
	}
	snap, aerr := p.validSnapshot()
	if aerr != nil {
		return Principal{}, aerr
	}
	expected, aerr := p.expectedAudienceFromSnapshot(snap)
	if aerr != nil {
		return Principal{}, aerr
	}
	if parsed.aud != expected {
		return Principal{}, p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "audience does not match this endpoint")
	}
	now := p.now()
	ts, ok := roster.ParseTimestamp(parsed.ts)
	if !ok {
		return Principal{}, p.makeAuthError("stale_timestamp", http.StatusUnauthorized, 0, "invalid timestamp")
	}
	if ts.Before(now.Add(-p.skew)) || ts.After(now.Add(p.skew)) {
		return Principal{}, p.makeAuthError("stale_timestamp", http.StatusUnauthorized, 0, "timestamp outside skew window")
	}
	if now.Before(p.startedAt.Add(p.skew)) && ts.Before(p.startedAt) {
		return Principal{}, p.makeAuthError("stale_timestamp", http.StatusUnauthorized, 0, "timestamp precedes verifier start time")
	}
	node, ok := snap.NodeByID(parsed.node)
	if !ok {
		return Principal{}, p.makeAuthError("unknown_node", http.StatusUnauthorized, 0, "node is not in the roster")
	}
	if _, revoked := snap.RevokedKey(node.Key); revoked {
		return Principal{}, p.makeAuthError("revoked_key", http.StatusUnauthorized, 0, "node key is revoked")
	}
	if r.BodySize < 0 {
		return Principal{}, p.makeAuthError("malformed_request", http.StatusBadRequest, 0, "negative body size")
	}
	if p.bodyLimit > 0 && r.BodySize > p.bodyLimit {
		return Principal{}, p.makeAuthError("body_too_large", http.StatusRequestEntityTooLarge, 0, "request body exceeds limit")
	}
	in := rosterauth.RequestInput{
		Method:     r.Method,
		Path:       r.Path,
		Query:      r.Query,
		Audience:   parsed.aud,
		Node:       parsed.node,
		Credential: parsed.cred,
		Timestamp:  parsed.ts,
		Nonce:      parsed.nonce,
		BodyDigest: r.BodyHash,
	}
	signingBytes, err := rosterauth.RequestSigningBytes(in)
	if err != nil {
		return Principal{}, p.makeAuthError("malformed_request", http.StatusUnauthorized, 0, "request cannot be signed")
	}
	pub, err := roster.ParsePublicKeyText(node.Key)
	if err != nil {
		return Principal{}, p.makeAuthError("bad_signature", http.StatusUnauthorized, 0, "node key is invalid")
	}
	rawSig, ok := decodeHexLowerPolicy(parsed.sig, ed25519.SignatureSize)
	if !ok || !roster.VerifySignature(pub, signingBytes, rawSig) {
		return Principal{}, p.makeAuthError("bad_signature", http.StatusUnauthorized, 0, "signature verification failed")
	}
	if aerr := p.checkAndInsertNonce(parsed.node, parsed.nonce, ts, now); aerr != nil {
		return Principal{}, aerr
	}
	binding := &rosterAuthBinding{
		node:    parsed.node,
		aud:     parsed.aud,
		cred:    parsed.cred,
		key:     node.Key,
		hasCred: parsed.hasCred,
		nonce:   parsed.nonce,
		snap:    snap,
	}
	// Peek at the credential only to set Principal.Holder on success; full
	// credential failure codes are produced by Authorize in spec order.
	var notAfter time.Time
	if parsed.hasCred {
		if c, ok := snap.CredentialByID(parsed.cred); ok {
			notAfter = c.NotAfter.Add(p.skew)
		}
	}
	holder := false
	if eval, cerr := p.evaluateCredential(snap, parsed.node, parsed.cred, parsed.hasCred, p.cfg.AgentID, now); cerr == nil && eval.holder {
		holder = true
	}
	return Principal{
		ID:            node.ID,
		Holder:        holder,
		NotAfter:      notAfter,
		rosterBinding: binding,
	}, nil
}

func decodeHexLowerPolicy(s string, wantBytes int) ([]byte, bool) {
	if len(s) != wantBytes*2 {
		return nil, false
	}
	for i := 0; i < len(s); i++ {
		c := s[i]
		if !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')) {
			return nil, false
		}
	}
	out, err := hex.DecodeString(s)
	if err != nil || len(out) != wantBytes {
		return nil, false
	}
	return out, true
}

type credentialEval struct {
	level    Level
	holder   bool
	notAfter time.Time
}

func (p *RosterProvider) evaluateCredential(snap *roster.Snapshot, nodeID, credID string, hasCred bool, agentID string, now time.Time) (credentialEval, *authError) {
	if !hasCred {
		return credentialEval{}, nil
	}
	if credID == "" {
		return credentialEval{}, p.makeAuthError("malformed_auth", http.StatusUnauthorized, 0, "empty credential")
	}
	if _, revoked := snap.RevokedCredential(credID); revoked {
		return credentialEval{}, p.makeAuthError("revoked_credential", http.StatusUnauthorized, 0, "credential is revoked")
	}
	cred, ok := snap.CredentialByID(credID)
	if !ok {
		return credentialEval{}, p.makeAuthError("unknown_credential", http.StatusUnauthorized, 0, "credential is not in the roster")
	}
	ev := credentialEval{notAfter: cred.NotAfter}
	if cred.Node != nodeID {
		return credentialEval{}, p.makeAuthError("credential_mismatch", http.StatusUnauthorized, 0, "credential node differs from request node")
	}
	if now.Add(p.skew).Before(cred.NotBefore) || !now.Add(-p.skew).Before(cred.NotAfter) {
		return credentialEval{}, p.makeAuthError("credential_expired", http.StatusUnauthorized, 0, "credential is outside its validity window")
	}
	if !containsLine(cred.Agents, agentID) {
		return credentialEval{}, p.makeAuthError("agent_not_in_scope", http.StatusUnauthorized, 0, "agent is not in credential scope")
	}
	level, ok := p.scopeTable[cred.Scope]
	if !ok {
		return credentialEval{}, p.makeAuthError("unknown_scope", http.StatusUnauthorized, 0, "scope is not in local scope table")
	}
	ev.level = level
	if level == LevelHolder {
		if !containsLine(cred.HolderFor, agentID) {
			return credentialEval{}, p.makeAuthError("holder_required", http.StatusUnauthorized, 0, "credential does not name agent in holder_for")
		}
		ag, ok := snap.AgentByID(agentID)
		if !ok || !containsLine(ag.Holders, nodeID) {
			return credentialEval{}, p.makeAuthError("holder_required", http.StatusUnauthorized, 0, "node is not a named holder for this agent")
		}
		ev.holder = true
	}
	return ev, nil
}

func containsLine(list []string, v string) bool {
	for _, s := range list {
		if s == v {
			return true
		}
	}
	return false
}

func (p *RosterProvider) checkAndInsertNonce(node, nonce string, ts, now time.Time) *authError {
	key := nonceKey{node: node, nonce: nonce}
	expiry := ts.Add(p.skew + time.Second)
	p.nonceMu.Lock()
	defer p.nonceMu.Unlock()
	// Only expired entries are ever removed.
	for len(p.expiryQ) > 0 && !now.Before(p.expiryQ[0].expiry) {
		item := heap.Pop(&p.expiryQ).(nonceExpiry)
		cur, ok := p.nonces[item.key]
		if !ok || !cur.Equal(item.expiry) {
			continue
		}
		delete(p.nonces, item.key)
		if n := p.perNode[item.key.node]; n <= 1 {
			delete(p.perNode, item.key.node)
		} else {
			p.perNode[item.key.node] = n - 1
		}
	}
	if exp, ok := p.nonces[key]; ok && now.Before(exp) {
		return p.makeAuthError("replay", http.StatusUnauthorized, 0, "nonce was already used")
	}
	if p.perNode[node] >= p.perNodeCap {
		return p.makeAuthError("nonce_cache_full", http.StatusServiceUnavailable, 1, "per-node nonce quota is full")
	}
	if len(p.nonces) >= p.nonceCap {
		return p.makeAuthError("nonce_cache_full", http.StatusServiceUnavailable, 1, "nonce cache is full")
	}
	p.nonces[key] = expiry
	p.perNode[node]++
	heap.Push(&p.expiryQ, nonceExpiry{key: key, expiry: expiry})
	return nil
}

// Authorize applies audience binding, revocation, credential scope, role
// baseline and the named-holder rule against the roster snapshot bound during
// Authenticate. Any error returns level 0.
func (p *RosterProvider) Authorize(ctx context.Context, principal Principal, agentID string) (Decision, error) {
	_ = ctx
	fail := func(aerr *authError) (Decision, error) {
		return Decision{Level: LevelNone, Reason: aerr.code}, aerr
	}
	b := principal.rosterBinding
	if b == nil || b.node != principal.ID {
		return Decision{Level: LevelNone, Reason: "principal lacks authentication binding"}, ErrUnauthenticated
	}
	snap := b.snap
	if snap == nil {
		return Decision{Level: LevelNone, Reason: "principal lacks roster snapshot binding"}, ErrUnauthenticated
	}
	if agentID != p.cfg.AgentID {
		return fail(p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "agent id does not match configured endpoint"))
	}
	expected, aerr := p.expectedAudienceFromSnapshot(snap)
	if aerr != nil {
		return fail(aerr)
	}
	if b.aud != expected {
		return fail(p.makeAuthError("bad_audience", http.StatusUnauthorized, 0, "audience does not match this endpoint"))
	}
	node, ok := snap.NodeByID(b.node)
	if !ok {
		return fail(p.makeAuthError("unknown_node", http.StatusUnauthorized, 0, "node is not in the roster"))
	}
	if _, revoked := snap.RevokedKey(node.Key); revoked {
		return fail(p.makeAuthError("revoked_key", http.StatusUnauthorized, 0, "node key is revoked"))
	}
	now := p.now()
	credEval, aerr := p.evaluateCredential(snap, b.node, b.cred, b.hasCred, agentID, now)
	if aerr != nil {
		return fail(aerr)
	}
	baseline := LevelNone
	for _, role := range node.Roles {
		if lvl, ok := p.roleBase[role]; ok && lvl > baseline {
			baseline = lvl
		}
	}
	effective := baseline
	if credEval.level > effective {
		effective = credEval.level
	}
	reason := "roster role baseline"
	if credEval.level > baseline {
		reason = "roster credential"
	} else if credEval.level > LevelNone && credEval.level == baseline {
		reason = "roster credential and role baseline"
	}
	if effective == LevelHolder && !principal.Holder {
		effective = LevelRuntime
		reason = "holder required for level 4"
		p.logger.Warn("policy: level 4 without holder flag capped at level 3",
			"principal", principal.ID, "agent_id", agentID)
	}
	var credEnd time.Time
	if !credEval.notAfter.IsZero() {
		credEnd = credEval.notAfter.Add(p.skew)
	}
	principal.NotAfter = credEnd
	until := p.rosterDeadline(snap, credEnd)
	d := Decision{Level: effective, Until: until, Reason: reason}
	if effective == LevelNone {
		d.Reason = "roster grants level 0"
	}
	return EnforceInvariants(principal, d, p.logger), nil
}

// VerifyRequest runs Authenticate and Authorize and then applies the section
// 4.8 step 13 required-level check, returning insufficient_level as a typed
// 403 error. It is a convenience for tools and test-vector runners; the
// endpoint uses Authenticate and Authorize directly.
func (p *RosterProvider) VerifyRequest(ctx context.Context, r *Request, requiredLevel Level) (Principal, Decision, error) {
	principal, err := p.Authenticate(ctx, r)
	if err != nil {
		return Principal{}, Decision{Level: LevelNone}, err
	}
	d, err := p.Authorize(ctx, principal, p.cfg.AgentID)
	if err != nil {
		return principal, d, err
	}
	if d.Level == LevelNone || d.Level < requiredLevel {
		aerr := p.makeAuthError("insufficient_level", http.StatusForbidden, 0, "effective level is insufficient")
		return principal, Decision{Level: LevelNone, Reason: "insufficient level"}, aerr
	}
	return principal, d, nil
}
