package main

import (
	"context"
	"crypto/ed25519"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/mmini-bot/agentstatus/rosterauth"
)

type agentResult struct {
	AgentID            string          `json:"agent_id"`
	Node               string          `json:"node"`
	Address            string          `json:"address"`
	Audience           string          `json:"audience"`
	Reachable          bool            `json:"reachable"`
	Error              *string         `json:"error"`
	Level              *int            `json:"level"`
	Credential         *string         `json:"credential"`
	CredentialNotAfter *string         `json:"credential_not_after"`
	Status             json.RawMessage `json:"status"`

	state string
	view  snapshotView
}

type availabilityView struct {
	Effective      string `json:"effective"`
	Since          string `json:"since"`
	HeartbeatAgeMS *int64 `json:"heartbeat_age_ms"`
	HangSuspected  *bool  `json:"hang_suspected"`
}

type progressView struct {
	Phase      string `json:"phase"`
	Step       *int64 `json:"step"`
	StepsTotal *int64 `json:"steps_total"`
}

type snapshotView struct {
	Availability *availabilityView `json:"availability"`
	Progress     *progressView     `json:"progress"`
}

func (v snapshotView) state() string {
	if v.Availability != nil && v.Availability.Effective != "" {
		return v.Availability.Effective
	}
	return "unknown"
}

type credentialTracker struct {
	mu sync.Mutex
	id string
}

func (t *credentialTracker) set(id string) {
	t.mu.Lock()
	t.id = id
	t.mu.Unlock()
}

func (t *credentialTracker) get() string {
	t.mu.Lock()
	defer t.mu.Unlock()
	return t.id
}

func queryAgent(sa selectedAgent, priv ed25519.PrivateKey, opts *options, credID string, nowFn func() time.Time) agentResult {
	return queryAgentWithSelector(sa, priv, opts, func(time.Time) string { return credID }, credID, nowFn)
}

func queryAgentWithSelector(sa selectedAgent, priv ed25519.PrivateKey, opts *options, selectCredentialAt func(time.Time) string, initialCred string, nowFn func() time.Time) agentResult {
	res := agentResult{
		AgentID:  sa.agentID,
		Node:     sa.nodeID,
		Address:  sa.address,
		Audience: sa.audience,
		state:    "unknown",
	}
	tracker := &credentialTracker{id: initialCred}
	if initialCred != "" {
		c := initialCred
		res.Credential = &c
	}
	rt, err := rosterauth.NewRoundTripper(rosterauth.Config{
		PrivateKey: priv,
		NodeID:     opts.nodeID,
		Audience:   sa.audience,
		Credential: initialCred,
		CredentialFunc: func(now time.Time) (string, error) {
			id := selectCredentialAt(now)
			tracker.set(id)
			return id, nil
		},
		Pins:       sa.pins,
		ServerName: sa.listenHost,
		NotBefore:  sa.notBefore,
		IssuedAt:   sa.issuedAt,
		NotAfter:   sa.notAfter,
		Skew:       opts.skew,
		Now:        nowFn,
	})
	if err != nil {
		code := "tls_error"
		res.Error = &code
		return res
	}
	defer rt.CloseIdleConnections()
	httpClient := &http.Client{
		Transport: rt,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return errors.New("redirects are not followed")
		},
	}
	endpoint := "https://" + sa.address + opts.path
	rc := newRPCClient(endpoint, httpClient)

	ctx, cancel := context.WithTimeout(context.Background(), opts.timeout)
	defer cancel()
	procErr := func() error {
		caps, err := rc.initialize(ctx)
		if err != nil {
			return err
		}
		whoText, err := rc.callToolText(ctx, "whoami", map[string]any{})
		if err != nil {
			return err
		}
		var who struct {
			Level     string  `json:"level"`
			ExpiresAt *string `json:"expires_at"`
		}
		if err := json.Unmarshal([]byte(whoText), &who); err != nil {
			return &protocolError{msg: "invalid whoami result"}
		}
		level, ok := parseLevelName(who.Level)
		if !ok {
			return &protocolError{msg: "unknown whoami level"}
		}
		lvl := level
		res.Level = &lvl
		if who.ExpiresAt != nil && *who.ExpiresAt != "" {
			exp := *who.ExpiresAt
			res.CredentialNotAfter = &exp
		}
		rawStatus, err := rc.readStatus(ctx, caps)
		if err != nil {
			return err
		}
		status, view, err := prepareStatus(rawStatus, opts.includeSensitive)
		if err != nil {
			return err
		}
		res.Status = status
		res.view = view
		res.state = view.state()
		res.Reachable = true
		return nil
	}()
	rc.deleteSession(ctx)
	if procErr != nil {
		code := classifyError(procErr)
		res.Reachable = false
		res.Error = &code
		res.Status = nil
		res.view = snapshotView{}
		res.state = "unknown"
		var authErr *authRefusal
		if errors.As(procErr, &authErr) && res.Level == nil {
			zero := 0
			res.Level = &zero
		}
	}
	if used := tracker.get(); used == "" {
		res.Credential = nil
	} else {
		c := used
		res.Credential = &c
	}
	return res
}

func parseLevelName(name string) (int, bool) {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "none", "0":
		return 0, true
	case "presence", "1":
		return 1, true
	case "progress", "2":
		return 2, true
	case "runtime", "3":
		return 3, true
	case "holder", "4":
		return 4, true
	default:
		return 0, false
	}
}

func prepareStatus(raw []byte, includeSensitive bool) (json.RawMessage, snapshotView, error) {
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(raw, &obj); err != nil || obj == nil || len(obj) == 0 {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	var view snapshotView
	if err := json.Unmarshal(raw, &view); err != nil {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	if view.Availability == nil || !stateValues[view.Availability.Effective] {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	schemaRaw, ok := obj["schema"]
	if !ok {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	var schema int
	if err := json.Unmarshal(schemaRaw, &schema); err != nil || schema != 1 {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	agentRaw, ok := obj["agent_id"]
	if !ok {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	var agentID string
	if err := json.Unmarshal(agentRaw, &agentID); err != nil || strings.TrimSpace(agentID) == "" {
		return nil, snapshotView{}, &protocolError{msg: "invalid status snapshot"}
	}
	if includeSensitive {
		return append(json.RawMessage(nil), raw...), view, nil
	}
	delete(obj, "sensitive")
	encoded, err := json.Marshal(obj)
	if err != nil {
		return nil, snapshotView{}, &protocolError{msg: "encoding status snapshot"}
	}
	return json.RawMessage(encoded), view, nil
}

func classifyError(err error) string {
	if err == nil {
		return ""
	}
	var authErr *authRefusal
	if errors.As(err, &authErr) {
		if authErr.Code != "" {
			return "auth:" + authErr.Code
		}
		return "auth:unauthorized"
	}
	if errors.Is(err, rosterauth.ErrRosterExpired) {
		return "auth:roster_expired"
	}
	if errors.Is(err, rosterauth.ErrRosterNotYetValid) {
		return "auth:roster_not_yet_valid"
	}
	if errors.Is(err, context.DeadlineExceeded) || errors.Is(err, os.ErrDeadlineExceeded) {
		return "timeout"
	}
	var netErr net.Error
	if errors.As(err, &netErr) && netErr.Timeout() {
		return "timeout"
	}
	if errors.Is(err, rosterauth.ErrPinMismatch) {
		return "tls_pin_mismatch"
	}
	if strings.Contains(strings.ToLower(err.Error()), "spki does not match") {
		return "tls_pin_mismatch"
	}
	var certVerifyErr *tls.CertificateVerificationError
	if errors.As(err, &certVerifyErr) {
		return "tls_error"
	}
	var unknownAuthority x509.UnknownAuthorityError
	if errors.As(err, &unknownAuthority) {
		return "tls_error"
	}
	var hostnameErr x509.HostnameError
	if errors.As(err, &hostnameErr) {
		return "tls_error"
	}
	var certInvalid x509.CertificateInvalidError
	if errors.As(err, &certInvalid) {
		return "tls_error"
	}
	lower := strings.ToLower(err.Error())
	if strings.Contains(lower, "tls:") || strings.Contains(lower, "x509:") || strings.Contains(lower, "certificate") {
		return "tls_error"
	}
	if errors.Is(err, syscall.ECONNREFUSED) {
		return "unreachable"
	}
	var opErr *net.OpError
	if errors.As(err, &opErr) {
		return "unreachable"
	}
	var urlErr *url.Error
	if errors.As(err, &urlErr) {
		return "unreachable"
	}
	return "protocol_error"
}

func writeText(w io.Writer, results []agentResult) error {
	tw := newTabWriter(w)
	var firstErr error
	if _, err := fmt.Fprintln(tw, "AGENT\tNODE\tLVL\tSTATE\tSINCE\tHB_AGE\tPHASE\tSTEP\tHANG\tNOTE"); err != nil && firstErr == nil {
		firstErr = err
	}
	for _, r := range results {
		lvl := "-"
		if r.Level != nil {
			lvl = fmt.Sprintf("%d", *r.Level)
		}
		state := r.state
		if state == "" {
			state = "unknown"
		}
		since := "-"
		hbAge := "-"
		hang := "-"
		if r.view.Availability != nil {
			if r.view.Availability.Since != "" {
				since = r.view.Availability.Since
			}
			if r.view.Availability.HeartbeatAgeMS != nil {
				hbAge = (time.Duration(*r.view.Availability.HeartbeatAgeMS) * time.Millisecond).String()
			}
			if r.view.Availability.HangSuspected != nil {
				if *r.view.Availability.HangSuspected {
					hang = "yes"
				} else {
					hang = "no"
				}
			}
		}
		phase := "-"
		step := "-"
		if r.view.Progress != nil {
			if r.view.Progress.Phase != "" {
				phase = r.view.Progress.Phase
			}
			if r.view.Progress.Step != nil {
				if r.view.Progress.StepsTotal != nil {
					step = fmt.Sprintf("%d/%d", *r.view.Progress.Step, *r.view.Progress.StepsTotal)
				} else {
					step = fmt.Sprintf("%d", *r.view.Progress.Step)
				}
			}
		}
		note := "-"
		if r.Error != nil {
			note = *r.Error
		}
		if _, err := fmt.Fprintf(tw, "%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\t%s\n",
			r.AgentID, r.Node, lvl, state, since, hbAge, phase, step, hang, note); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if err := tw.Flush(); err != nil && firstErr == nil {
		firstErr = err
	}
	return firstErr
}

func writeJSON(w io.Writer, results []agentResult) error {
	if results == nil {
		results = []agentResult{}
	}
	data, err := json.MarshalIndent(results, "", "  ")
	if err != nil {
		return err
	}
	data = append(data, '\n')
	_, err = w.Write(data)
	return err
}
