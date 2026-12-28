package main

import (
	"bufio"
	"context"
	"crypto/ed25519"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"os"
	"os/signal"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/mmini-bot/agentstatus/roster"
	"github.com/mmini-bot/agentstatus/rosterauth"
)

const (
	watchMaxAgents     = 64
	watchClosureRetry  = 60 * time.Second
	watchBackoffBase   = time.Second
	watchBackoffMax    = 60 * time.Second
	watchDeleteTimeout = 2 * time.Second
	watchMaxSSELine    = 64 << 10
	watchMaxSSEEvent   = 256 << 10
)

type watchEvent struct {
	result agentResult
}

type rosterState struct {
	mu    sync.Mutex
	opts  *options
	nowFn func() time.Time
	snap  *roster.Snapshot
}

func (r *rosterState) current() *roster.Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.snap
}

// refresh re-verifies the local roster from disk before a new session. On
// any local error the last verified snapshot is kept.
func (r *rosterState) refresh() *roster.Snapshot {
	r.mu.Lock()
	defer r.mu.Unlock()
	snap, err := loadVerifiedRoster(r.opts, r.nowFn())
	if err == nil && snap != nil {
		r.snap = snap
	}
	return r.snap
}

func watchSelected(opts *options, snap *roster.Snapshot, priv ed25519.PrivateKey, scopeTable map[string]int, selected []selectedAgent, stdout, stderr io.Writer, now func() time.Time) int {
	if len(selected) > watchMaxAgents {
		fmt.Fprintf(stderr, "fleetview: --watch selection has %d agents; the limit is %d\n", len(selected), watchMaxAgents)
		return 2
	}
	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt)
	defer stop()
	return runWatch(ctx, opts, snap, priv, scopeTable, selected, stdout, stderr, now)
}

func runWatch(ctx context.Context, opts *options, snap *roster.Snapshot, priv ed25519.PrivateKey, scopeTable map[string]int, selected []selectedAgent, stdout, stderr io.Writer, now func() time.Time) int {
	overrides, lerr := loadAddrOverrides(opts.addrFile, opts.cliAddrs)
	if lerr != nil {
		fmt.Fprintf(stderr, "fleetview: %s\n", lerr.Error())
		return 3
	}
	if snap != nil {
		for _, sa := range selected {
			if _, ok := overrides[sa.agentID]; ok {
				continue
			}
			if node, ok := snap.NodeByID(sa.nodeID); ok && sa.address != node.Listen {
				overrides[sa.agentID] = sa.address
			}
		}
	}
	rosters := &rosterState{opts: opts, nowFn: now, snap: snap}
	events := make(chan watchEvent, len(selected)*4+16)
	watchCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	var wg sync.WaitGroup
	for _, sa := range selected {
		wg.Add(1)
		go func(sa selectedAgent) {
			defer wg.Done()
			wa := &watchAgent{
				sa:         sa,
				priv:       priv,
				opts:       opts,
				scopeTable: scopeTable,
				nowFn:      now,
				rosters:    rosters,
				events:     events,
				overrides:  overrides,
				res: agentResult{
					AgentID:  sa.agentID,
					Node:     sa.nodeID,
					Address:  sa.address,
					Audience: sa.audience,
					state:    "unknown",
				},
			}
			wa.run(watchCtx)
		}(sa)
	}
	stopAgents := func() {
		cancel()
		wg.Wait()
	}

	stateSet := map[string]bool{}
	for _, s := range opts.states {
		stateSet[strings.ToLower(strings.TrimSpace(s))] = true
	}
	latest := make(map[string]agentResult, len(selected))
	initialDone := make(map[string]bool, len(selected))
	allInitial := false
	tableStarted := false
	initialReported := false
	jsonMatched := false

	writeInitial := func() bool {
		display := make([]agentResult, 0, len(selected))
		for _, sa := range selected {
			res, ok := latest[sa.agentID]
			if !ok {
				continue
			}
			if resultMatches(res, opts, stateSet) {
				display = append(display, res)
			}
		}
		if len(display) == 0 && len(latest) > 0 {
			fmt.Fprintln(stderr, "fleetview: no agents matched output filters")
		}
		if opts.jsonOutput {
			for _, res := range display {
				if err := writeJSONLine(stdout, res); err != nil {
					fmt.Fprintf(stderr, "fleetview: %v\n", err)
					return false
				}
			}
			return true
		}
		if err := writeText(stdout, display); err != nil {
			fmt.Fprintf(stderr, "fleetview: %v\n", err)
			return false
		}
		return true
	}

	writeUpdate := func(ev watchEvent) bool {
		if opts.jsonOutput {
			if !resultMatches(ev.result, opts, stateSet) {
				return true
			}
			if err := writeJSONLine(stdout, ev.result); err != nil {
				fmt.Fprintf(stderr, "fleetview: %v\n", err)
				return false
			}
			return true
		}
		display := make([]agentResult, 0, len(selected))
		for _, sa := range selected {
			res, ok := latest[sa.agentID]
			if !ok {
				continue
			}
			if resultMatches(res, opts, stateSet) {
				display = append(display, res)
			}
		}
		if err := writeText(stdout, display); err != nil {
			fmt.Fprintf(stderr, "fleetview: %v\n", err)
			return false
		}
		return true
	}

	for {
		if watchCtx.Err() != nil {
			stopAgents()
			return 0
		}
		select {
		case <-watchCtx.Done():
			stopAgents()
			return 0
		case ev := <-events:
			latest[ev.result.AgentID] = ev.result
			if !allInitial {
				initialDone[ev.result.AgentID] = true
				if len(initialDone) >= len(selected) {
					allInitial = true
				}
			}
			if opts.jsonOutput {
				if resultMatches(ev.result, opts, stateSet) {
					if err := writeJSONLine(stdout, ev.result); err != nil {
						fmt.Fprintf(stderr, "fleetview: %v\n", err)
						stopAgents()
						return 1
					}
					jsonMatched = true
				}
				if allInitial && !initialReported {
					initialReported = true
					if !jsonMatched {
						fmt.Fprintln(stderr, "fleetview: no agents matched output filters")
					}
				}
				continue
			}
			if !allInitial {
				continue
			}
			if !tableStarted {
				tableStarted = true
				if !writeInitial() {
					stopAgents()
					return 1
				}
				continue
			}
			if !writeUpdate(ev) {
				stopAgents()
				return 1
			}
		}
	}
}

func resultMatches(r agentResult, opts *options, stateSet map[string]bool) bool {
	if len(stateSet) > 0 && !stateSet[r.state] {
		return false
	}
	if opts.minLevelSet && (r.Level == nil || *r.Level < opts.minLevel) {
		return false
	}
	return true
}

func writeJSONLine(w io.Writer, result agentResult) error {
	data, err := json.Marshal(result)
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}

type watchOutcomeKind int

const (
	watchCanceled watchOutcomeKind = iota
	watchClosingMarker
	watchSession404
	watchAuthFailure
	watchConnectionLost
	watchProtocolFailure
)

type watchOutcome struct {
	kind watchOutcomeKind
	err  error
}

type streamLossError struct {
	err error
}

func (e *streamLossError) Error() string {
	if e.err == nil {
		return "stream lost"
	}
	return "stream lost: " + e.err.Error()
}

func (e *streamLossError) Unwrap() error { return e.err }

type setupSession404Error struct {
	err error
}

func (e *setupSession404Error) Error() string { return e.err.Error() }

func (e *setupSession404Error) Unwrap() error { return e.err }

func isSetupSession404(err error) bool {
	var setupErr *setupSession404Error
	return errors.As(err, &setupErr)
}

type watchSession struct {
	rt                 *rosterauth.RoundTripper
	client             *http.Client
	rc                 *rpcClient
	caps               serverCaps
	tracker            *credentialTracker
	level              *int
	credentialNotAfter *string
}

type watchStream struct {
	resp    *http.Response
	cancel  context.CancelFunc
	scanner *sseScanner
}

type watchAgent struct {
	sa         selectedAgent
	priv       ed25519.PrivateKey
	opts       *options
	scopeTable map[string]int
	nowFn      func() time.Time
	rosters    *rosterState
	events     chan<- watchEvent
	overrides  map[string]string
	sleepFn    func(context.Context, time.Duration) bool

	session *watchSession
	stream  *watchStream
	tracker *credentialTracker
	done    <-chan struct{}
	res     agentResult
}

func (w *watchAgent) sleep(ctx context.Context, d time.Duration) bool {
	if w.sleepFn != nil {
		return w.sleepFn(ctx, d)
	}
	return sleepContext(ctx, d)
}

func (w *watchAgent) run(ctx context.Context) {
	w.done = ctx.Done()
	defer w.cleanup()
	backoff := watchBackoffBase
	closureMode := false
	reconnect := false

	for {
		if ctx.Err() != nil {
			return
		}

		if w.session == nil {
			snap := w.rosters.refresh()
			err := w.startSession(ctx, snap)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				if isSetupSession404(err) && !closureMode {
					w.discardSession(false)
					closureMode = true
					reconnect = false
					continue
				}
				w.emitUnknown(err)
				if closureMode || isAuthWatchError(err) {
					if !w.sleep(ctx, watchClosureRetry) {
						return
					}
				} else {
					if !w.sleep(ctx, backoff) {
						return
					}
					backoff = nextWatchBackoff(backoff)
				}
				continue
			}
			backoff = watchBackoffBase
			closureMode = false
			reconnect = false
		} else if reconnect {
			if !w.sleep(ctx, backoff) {
				return
			}
			backoff = nextWatchBackoff(backoff)
			snap := w.rosters.refresh()
			sa, err := resolveWatchAgent(snap, w.sa.agentID, w.overrides)
			if err != nil {
				w.discardSession(true)
				closureMode = true
				reconnect = false
				continue
			}
			if !watchBindingEqual(w.sa, sa) || !watchBindingValid(sa, w.now(), w.opts.skew) {
				w.discardSession(true)
				reconnect = false
				continue
			}
			err = w.reopenAndRead(ctx)
			if err != nil {
				if ctx.Err() != nil {
					return
				}
				switch {
				case isSession404(err):
					w.discardSession(false)
					closureMode = true
					reconnect = false
				case isAuthWatchError(err):
					w.discardSession(true)
					closureMode = true
					reconnect = false
				default:
					w.emitUnknown(err)
				}
				continue
			}
			backoff = watchBackoffBase
			reconnect = false
		}

		out := w.pump(ctx)
		switch out.kind {
		case watchCanceled:
			return
		case watchClosingMarker, watchSession404:
			w.discardSession(false)
			closureMode = true
			reconnect = false
		case watchAuthFailure:
			w.discardSession(true)
			closureMode = true
			reconnect = false
		case watchConnectionLost:
			w.closeStreamOnly()
			reconnect = true
			w.emitUnknown(out.err)
		case watchProtocolFailure:
			w.discardSession(true)
			w.emitUnknown(out.err)
			if !w.sleep(ctx, watchClosureRetry) {
				return
			}
			closureMode = true
			reconnect = false
		}
	}
}

func watchBindingEqual(a, b selectedAgent) bool {
	if a.agentID != b.agentID ||
		a.nodeID != b.nodeID ||
		a.address != b.address ||
		a.audience != b.audience ||
		a.listenHost != b.listenHost ||
		!a.notBefore.Equal(b.notBefore) ||
		!a.issuedAt.Equal(b.issuedAt) ||
		!a.notAfter.Equal(b.notAfter) ||
		len(a.pins) != len(b.pins) {
		return false
	}
	for i := range a.pins {
		if a.pins[i] != b.pins[i] {
			return false
		}
	}
	return true
}

func watchBindingValid(sa selectedAgent, now time.Time, skew time.Duration) bool {
	now = now.UTC()
	if skew < 0 {
		skew = 0
	}
	if now.Add(skew).Before(sa.notBefore) {
		return false
	}
	if !sa.issuedAt.IsZero() && sa.issuedAt.After(now.Add(skew)) {
		return false
	}
	if !now.Add(-skew).Before(sa.notAfter) {
		return false
	}
	return true
}

func (w *watchAgent) now() time.Time {
	if w.nowFn != nil {
		return w.nowFn()
	}
	return time.Now()
}

func resolveWatchAgent(snap *roster.Snapshot, agentID string, overrides map[string]string) (selectedAgent, error) {
	if snap == nil {
		return selectedAgent{}, &protocolError{msg: "no verified roster snapshot"}
	}
	var ag roster.Agent
	found := false
	for _, candidate := range snap.Agents() {
		if candidate.ID == agentID {
			ag = candidate
			found = true
			break
		}
	}
	if !found {
		return selectedAgent{}, &protocolError{msg: "agent binding missing from roster"}
	}
	node, ok := snap.NodeByID(ag.Node)
	if !ok {
		return selectedAgent{}, &protocolError{msg: "agent owner missing from roster"}
	}
	if !node.HasListen || node.Listen == "" {
		return selectedAgent{}, &protocolError{msg: "agent owner has no listen address"}
	}
	host := roster.ListenHost(node.Listen)
	if host == "" {
		return selectedAgent{}, &protocolError{msg: "agent owner has an invalid listen address"}
	}
	address := node.Listen
	if override, ok := overrides[ag.ID]; ok {
		address = override
	}
	return selectedAgent{
		agentID:    ag.ID,
		nodeID:     ag.Node,
		address:    address,
		audience:   ag.ID + "@" + host,
		listenHost: host,
		pins:       append([]string(nil), node.TLSSPKISHA256...),
		notBefore:  snap.NotBefore(),
		issuedAt:   snap.IssuedAt(),
		notAfter:   snap.NotAfter(),
	}, nil
}

func fetchWhoami(ctx context.Context, rc *rpcClient) (int, *string, error) {
	whoText, err := rc.callToolText(ctx, "whoami", map[string]any{})
	if err != nil {
		return 0, nil, err
	}
	var who struct {
		Level     string  `json:"level"`
		ExpiresAt *string `json:"expires_at"`
	}
	if err := json.Unmarshal([]byte(whoText), &who); err != nil {
		return 0, nil, &protocolError{msg: "invalid whoami result"}
	}
	level, ok := parseLevelName(who.Level)
	if !ok {
		return 0, nil, &protocolError{msg: "unknown whoami level"}
	}
	var expires *string
	if who.ExpiresAt != nil && *who.ExpiresAt != "" {
		exp := *who.ExpiresAt
		expires = &exp
	}
	return level, expires, nil
}

func (w *watchAgent) startSession(ctx context.Context, snap *roster.Snapshot) error {
	w.closeStreamOnly()
	w.tracker = &credentialTracker{}
	sa, err := resolveWatchAgent(snap, w.sa.agentID, w.overrides)
	if err != nil {
		return err
	}
	w.sa = sa
	w.res.Node = sa.nodeID
	w.res.Address = sa.address
	w.res.Audience = sa.audience
	tracker := w.tracker
	selectAt := func(at time.Time) string {
		cur := w.rosters.current()
		return selectCredential(cur, w.opts.nodeID, sa.agentID, w.scopeTable, w.opts.includeSensitive, at.UTC(), w.opts.skew, w.opts.cred)
	}
	rt, err := rosterauth.NewRoundTripper(rosterauth.Config{
		PrivateKey: w.priv,
		NodeID:     w.opts.nodeID,
		Audience:   sa.audience,
		CredentialFunc: func(now time.Time) (string, error) {
			id := selectAt(now)
			tracker.set(id)
			return id, nil
		},
		Pins:       sa.pins,
		ServerName: sa.listenHost,
		NotBefore:  sa.notBefore,
		IssuedAt:   sa.issuedAt,
		NotAfter:   sa.notAfter,
		Skew:       w.opts.skew,
		Now:        w.nowFn,
	})
	if err != nil {
		return err
	}
	httpClient := &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed")
		},
	}
	rc := newRPCClient("https://"+sa.address+w.opts.path, httpClient)
	sess := &watchSession{rt: rt, client: httpClient, rc: rc, tracker: tracker}

	setupCtx, cancelSetup := context.WithTimeout(ctx, w.opts.timeout)
	defer cancelSetup()
	caps, err := rc.initialize(setupCtx)
	if err != nil {
		if isSetupSession404(err) {
			w.releaseSession(rc, rt, false)
			return err
		}
		w.releaseSession(rc, rt, true)
		return err
	}
	sess.caps = caps

	failSetup := func(err error) error {
		w.closeStreamOnly()
		w.releaseSession(rc, rt, !isSession404(err))
		w.session = nil
		if isSession404(err) {
			return &setupSession404Error{err: err}
		}
		return err
	}

	level, expires, err := fetchWhoami(setupCtx, rc)
	if err != nil {
		return failSetup(err)
	}
	err = rc.subscribeStatus(setupCtx)
	if err != nil {
		return failSetup(err)
	}

	w.session = sess
	lvl := level
	sess.level = &lvl
	sess.credentialNotAfter = expires
	w.res.Level = sess.level
	w.res.CredentialNotAfter = sess.credentialNotAfter
	if err := w.openStream(ctx); err != nil {
		return failSetup(err)
	}
	if err := w.readAndEmit(setupCtx, false); err != nil {
		return failSetup(err)
	}
	return nil
}

func (w *watchAgent) deleteTimeout() time.Duration {
	timeout := watchDeleteTimeout
	if w.opts.timeout > 0 && w.opts.timeout < timeout {
		timeout = w.opts.timeout
	}
	return timeout
}

func (w *watchAgent) releaseSession(rc *rpcClient, rt *rosterauth.RoundTripper, deleteRemote bool) {
	if deleteRemote && rc != nil && rc.sessionID != "" {
		delCtx, cancel := context.WithTimeout(context.Background(), w.deleteTimeout())
		rc.deleteSession(delCtx)
		cancel()
	}
	if rt != nil {
		rt.CloseIdleConnections()
	}
}

func (w *watchAgent) abortNewSession(rc *rpcClient, rt *rosterauth.RoundTripper) {
	w.releaseSession(rc, rt, true)
}

func (w *watchAgent) reopenAndRead(ctx context.Context) error {
	if err := w.openStream(ctx); err != nil {
		return err
	}
	if err := w.readAndEmit(ctx, true); err != nil {
		w.closeStreamOnly()
		return err
	}
	return nil
}

func (w *watchAgent) openStream(ctx context.Context) error {
	w.closeStreamOnly()
	if w.session == nil {
		return &protocolError{msg: "no session"}
	}
	for attempt := 0; ; attempt++ {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		streamCtx, cancel := context.WithCancel(ctx)
		req, err := newWatchStreamRequest(streamCtx, w.session.rc)
		if err != nil {
			cancel()
			return err
		}
		var timedOut atomic.Bool
		timer := time.AfterFunc(w.opts.timeout, func() {
			timedOut.Store(true)
			cancel()
		})
		resp, err := w.session.client.Do(req)
		stopped := timer.Stop()
		if err != nil {
			cancel()
			if timedOut.Load() && ctx.Err() == nil {
				return context.DeadlineExceeded
			}
			return err
		}
		if !stopped && timedOut.Load() {
			_ = resp.Body.Close()
			cancel()
			return context.DeadlineExceeded
		}
		if resp.StatusCode == http.StatusNotFound {
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			cancel()
			return &httpStatusError{Status: http.StatusNotFound}
		}
		rawCode := resp.Header.Get("AgentStatus-Error")
		if rawCode != "" && watchRefusalStatus(resp.StatusCode) {
			code := normalizeRefusalCode(rawCode)
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			cancel()
			if code == "nonce_cache_full" && resp.StatusCode == http.StatusServiceUnavailable && attempt == 0 && retryAfter >= 0 {
				if !sleepContext(ctx, retryAfter) {
					return ctx.Err()
				}
				continue
			}
			return &authRefusal{Code: code, Status: resp.StatusCode, RetryAfter: retryAfter}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status := resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			cancel()
			return &httpStatusError{Status: status}
		}
		ct := resp.Header.Get("Content-Type")
		if ct != "" {
			if mt, _, err := mime.ParseMediaType(ct); err == nil && strings.ToLower(mt) != "text/event-stream" {
				_ = resp.Body.Close()
				cancel()
				return &protocolError{msg: "unexpected stream content type"}
			}
		}
		w.stream = &watchStream{resp: resp, cancel: cancel, scanner: newSSEScanner(resp.Body)}
		return nil
	}
}

func watchRefusalStatus(status int) bool {
	return status == http.StatusUnauthorized ||
		status == http.StatusForbidden ||
		status == http.StatusRequestEntityTooLarge ||
		status == http.StatusServiceUnavailable
}

func newWatchStreamRequest(ctx context.Context, rc *rpcClient) (*http.Request, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rc.endpoint, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("Accept", "text/event-stream")
	if rc.sessionID != "" {
		req.Header.Set("Mcp-Session-Id", rc.sessionID)
	}
	if rc.protocolVersion != "" {
		req.Header.Set("MCP-Protocol-Version", rc.protocolVersion)
	}
	return req, nil
}

func (c *rpcClient) subscribeStatus(ctx context.Context) error {
	_, err := c.request(ctx, "resources/subscribe", map[string]any{"uri": "status://self"})
	return err
}

func (w *watchAgent) readAndEmit(ctx context.Context, refreshAuth bool) error {
	if w.session == nil {
		return &protocolError{msg: "no session"}
	}
	readCtx, cancel := context.WithTimeout(ctx, w.opts.timeout)
	if refreshAuth {
		level, expires, err := fetchWhoami(readCtx, w.session.rc)
		if err != nil {
			cancel()
			return err
		}
		lvl := level
		w.session.level = &lvl
		w.session.credentialNotAfter = expires
	}
	raw, err := w.session.rc.readStatus(readCtx, w.session.caps)
	cancel()
	if err != nil {
		return err
	}
	status, view, err := prepareStatus(raw, w.opts.includeSensitive)
	if err != nil {
		return err
	}
	res := w.res
	res.Status = status
	res.view = view
	res.state = view.state()
	res.Reachable = true
	res.Error = nil
	res.Level = w.session.level
	res.CredentialNotAfter = w.session.credentialNotAfter
	if w.session.tracker != nil {
		if id := w.session.tracker.get(); id == "" {
			res.Credential = nil
		} else {
			c := id
			res.Credential = &c
		}
	}
	w.res = res
	w.emit(res)
	return nil
}

func (w *watchAgent) emitUnknown(err error) {
	code := watchErrorCode(err)
	res := w.res
	res.Reachable = false
	res.Error = &code
	res.Status = nil
	res.view = snapshotView{}
	res.state = "unknown"
	res.CredentialNotAfter = nil
	if strings.HasPrefix(code, "auth:") {
		zero := 0
		res.Level = &zero
	} else {
		res.Level = nil
	}
	if w.tracker != nil {
		if id := w.tracker.get(); id == "" {
			res.Credential = nil
		} else {
			c := id
			res.Credential = &c
		}
	} else {
		res.Credential = nil
	}
	w.res = res
	w.emit(res)
}

func (w *watchAgent) emit(res agentResult) {
	select {
	case w.events <- watchEvent{result: res}:
	case <-w.done:
	}
}

func (w *watchAgent) pump(ctx context.Context) watchOutcome {
	if w.stream == nil {
		return watchOutcome{kind: watchConnectionLost, err: &streamLossError{err: errors.New("stream closed")}}
	}
	for {
		event, err := w.stream.scanner.next()
		if err != nil {
			if ctx.Err() != nil {
				return watchOutcome{kind: watchCanceled}
			}
			return watchOutcome{kind: watchConnectionLost, err: &streamLossError{err: err}}
		}
		notif, ok := decodeWatchNotification(event.data)
		if !ok {
			continue
		}
		if notif.closed {
			return watchOutcome{kind: watchClosingMarker}
		}
		if !notif.updated {
			continue
		}
		if err := w.readAndEmit(ctx, true); err != nil {
			if ctx.Err() != nil {
				return watchOutcome{kind: watchCanceled}
			}
			switch {
			case isSession404(err):
				return watchOutcome{kind: watchSession404, err: err}
			case isAuthWatchError(err):
				return watchOutcome{kind: watchAuthFailure, err: err}
			default:
				if watchErrorCode(err) == "protocol_error" {
					return watchOutcome{kind: watchProtocolFailure, err: err}
				}
				return watchOutcome{kind: watchConnectionLost, err: err}
			}
		}
	}
}

func (w *watchAgent) closeStreamOnly() {
	if w.stream == nil {
		return
	}
	if w.stream.cancel != nil {
		w.stream.cancel()
	}
	if w.stream.resp != nil {
		_ = w.stream.resp.Body.Close()
	}
	w.stream = nil
}

func (w *watchAgent) discardSession(deleteRemote bool) {
	w.closeStreamOnly()
	if w.session != nil {
		sess := w.session
		w.session = nil
		w.releaseSession(sess.rc, sess.rt, deleteRemote)
	}
}

func (w *watchAgent) cleanup() {
	w.closeStreamOnly()
	if w.session == nil {
		return
	}
	sess := w.session
	w.session = nil
	w.releaseSession(sess.rc, sess.rt, true)
}

func isSession404(err error) bool {
	var statusErr *httpStatusError
	return errors.As(err, &statusErr) && statusErr.Status == http.StatusNotFound
}

func isAuthWatchError(err error) bool {
	var authErr *authRefusal
	if errors.As(err, &authErr) {
		return true
	}
	return errors.Is(err, rosterauth.ErrRosterExpired) || errors.Is(err, rosterauth.ErrRosterNotYetValid)
}

func watchErrorCode(err error) string {
	var loss *streamLossError
	if errors.As(err, &loss) {
		return "unreachable"
	}
	return classifyError(err)
}

func nextWatchBackoff(d time.Duration) time.Duration {
	d *= 2
	if d > watchBackoffMax {
		d = watchBackoffMax
	}
	return d
}

type sseScanner struct {
	r *bufio.Reader
}

func newSSEScanner(r io.Reader) *sseScanner {
	return &sseScanner{r: bufio.NewReaderSize(r, 64<<10)}
}

type sseEvent struct {
	event string
	data  []byte
}

var (
	errSSELineTooLong   = errors.New("SSE line exceeds size limit")
	errSSEEventTooLarge = errors.New("SSE event exceeds size limit")
)

func (s *sseScanner) readLine() (string, error) {
	var buf []byte
	for {
		fragment, err := s.r.ReadSlice('\n')
		if len(buf)+len(fragment) > watchMaxSSELine {
			return "", errSSELineTooLong
		}
		buf = append(buf, fragment...)
		if err == bufio.ErrBufferFull {
			continue
		}
		return string(buf), err
	}
}

func (s *sseScanner) next() (sseEvent, error) {
	var eventName string
	var dataLines []string
	eventBytes := 0
	addData := func(value string) error {
		if eventBytes+len(value) > watchMaxSSEEvent {
			return errSSEEventTooLarge
		}
		eventBytes += len(value)
		dataLines = append(dataLines, value)
		return nil
	}
	for {
		line, err := s.readLine()
		if err != nil {
			if len(line) > 0 && err == io.EOF {
				line = strings.TrimRight(line, "\r\n")
				if strings.HasPrefix(line, "data:") {
					data := line[len("data:"):]
					if strings.HasPrefix(data, " ") {
						data = data[1:]
					}
					if addErr := addData(data); addErr != nil {
						return sseEvent{}, addErr
					}
				}
				if len(dataLines) > 0 {
					return sseEvent{event: eventName, data: []byte(strings.Join(dataLines, "\n"))}, nil
				}
			}
			return sseEvent{}, err
		}
		line = strings.TrimRight(line, "\r\n")
		if line == "" {
			if len(dataLines) > 0 {
				return sseEvent{event: eventName, data: []byte(strings.Join(dataLines, "\n"))}, nil
			}
			eventName = ""
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		field, value, found := strings.Cut(line, ":")
		if found && strings.HasPrefix(value, " ") {
			value = value[1:]
		}
		switch field {
		case "data":
			if err := addData(value); err != nil {
				return sseEvent{}, err
			}
		case "event":
			eventName = value
		}
	}
}

type watchNotification struct {
	updated bool
	closed  bool
}

func decodeWatchNotification(data []byte) (watchNotification, bool) {
	if len(data) == 0 {
		return watchNotification{}, false
	}
	var msg struct {
		JSONRPC string          `json:"jsonrpc"`
		Method  string          `json:"method"`
		Params  json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(data, &msg); err != nil {
		return watchNotification{}, false
	}
	if msg.Method != "notifications/resources/updated" {
		return watchNotification{}, false
	}
	var params struct {
		URI  string                     `json:"uri"`
		Meta map[string]json.RawMessage `json:"_meta"`
	}
	if err := json.Unmarshal(msg.Params, &params); err != nil {
		return watchNotification{}, false
	}
	if params.URI != "status://self" {
		return watchNotification{}, false
	}
	notif := watchNotification{updated: true}
	if raw, ok := params.Meta["agentstatus/subscription"]; ok {
		var marker string
		if json.Unmarshal(raw, &marker) == nil && marker == "closed" {
			notif.closed = true
		}
	}
	return notif, true
}
