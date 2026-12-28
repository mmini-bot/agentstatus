package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"strconv"
	"strings"
	"time"
)

const mcpProtocolVersion = "2025-06-18"

const maxRPCResponseBytes = 8 << 20

var knownRefusalCodes = map[string]bool{
	"missing_auth":         true,
	"malformed_auth":       true,
	"unsupported_version":  true,
	"no_roster":            true,
	"roster_expired":       true,
	"roster_not_yet_valid": true,
	"roster_fork":          true,
	"no_anchor":            true,
	"io_error":             true,
	"bad_audience":         true,
	"stale_timestamp":      true,
	"unknown_node":         true,
	"revoked_key":          true,
	"body_too_large":       true,
	"bad_signature":        true,
	"malformed_request":    true,
	"replay":               true,
	"nonce_cache_full":     true,
	"revoked_credential":   true,
	"unknown_credential":   true,
	"credential_mismatch":  true,
	"credential_expired":   true,
	"agent_not_in_scope":   true,
	"unknown_scope":        true,
	"holder_required":      true,
	"insufficient_level":   true,
	"unauthorized":         true,
}

func normalizeRefusalCode(raw string) string {
	raw = strings.TrimSpace(raw)
	if knownRefusalCodes[raw] {
		return raw
	}
	return "unknown_error"
}

type authRefusal struct {
	Code       string
	Status     int
	RetryAfter time.Duration
}

func (e *authRefusal) Error() string {
	if e.Code != "" {
		return "auth:" + e.Code
	}
	return fmt.Sprintf("HTTP status %d", e.Status)
}

type httpStatusError struct {
	Status int
}

func (e *httpStatusError) Error() string {
	return fmt.Sprintf("unexpected HTTP status %d", e.Status)
}

type rpcError struct {
	Code    int
	Message string
}

func (e *rpcError) Error() string {
	return fmt.Sprintf("JSON-RPC error %d: %s", e.Code, e.Message)
}

type protocolError struct {
	msg string
}

func (e *protocolError) Error() string { return e.msg }

type rpcResponse struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      json.RawMessage `json:"id"`
	Result  json.RawMessage `json:"result"`
	Error   *rpcError       `json:"error"`
}

type rpcClient struct {
	endpoint        string
	client          *http.Client
	sessionID       string
	protocolVersion string
	nextID          int
}

func newRPCClient(endpoint string, client *http.Client) *rpcClient {
	return &rpcClient{endpoint: endpoint, client: client, nextID: 1}
}

func (c *rpcClient) do(ctx context.Context, method string, body []byte) (*http.Response, []byte, error) {
	for attempt := 0; ; attempt++ {
		var reader io.Reader
		if body != nil {
			reader = bytes.NewReader(body)
		}
		req, err := http.NewRequestWithContext(ctx, method, c.endpoint, reader)
		if err != nil {
			return nil, nil, err
		}
		if body != nil {
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("Accept", "application/json, text/event-stream")
		}
		if c.sessionID != "" {
			req.Header.Set("Mcp-Session-Id", c.sessionID)
		}
		if c.protocolVersion != "" {
			req.Header.Set("MCP-Protocol-Version", c.protocolVersion)
		}
		resp, err := c.client.Do(req)
		if err != nil {
			return nil, nil, err
		}
		if c.sessionID == "" {
			if sid := resp.Header.Get("Mcp-Session-Id"); sid != "" {
				c.sessionID = sid
			}
		}
		rawCode := resp.Header.Get("AgentStatus-Error")
		if rawCode != "" && (resp.StatusCode == http.StatusUnauthorized ||
			resp.StatusCode == http.StatusForbidden ||
			resp.StatusCode == http.StatusRequestEntityTooLarge ||
			resp.StatusCode == http.StatusServiceUnavailable) {
			code := normalizeRefusalCode(rawCode)
			retryAfter := parseRetryAfter(resp.Header.Get("Retry-After"))
			_, _ = io.Copy(io.Discard, resp.Body)
			_ = resp.Body.Close()
			if code == "nonce_cache_full" && resp.StatusCode == http.StatusServiceUnavailable && attempt == 0 && retryAfter >= 0 {
				if !sleepContext(ctx, retryAfter) {
					return nil, nil, ctx.Err()
				}
				continue
			}
			return nil, nil, &authRefusal{Code: code, Status: resp.StatusCode, RetryAfter: retryAfter}
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			status := resp.StatusCode
			_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
			_ = resp.Body.Close()
			return nil, nil, &httpStatusError{Status: status}
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, maxRPCResponseBytes+1))
		_ = resp.Body.Close()
		if err != nil {
			return nil, nil, err
		}
		if len(data) > maxRPCResponseBytes {
			return nil, nil, &protocolError{msg: "response exceeds size limit"}
		}
		return resp, data, nil
	}
}

func (c *rpcClient) request(ctx context.Context, method string, params any) (json.RawMessage, error) {
	id := c.nextID
	c.nextID++
	payload := struct {
		JSONRPC string `json:"jsonrpc"`
		ID      int    `json:"id"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JSONRPC: "2.0", ID: id, Method: method, Params: params}
	body, err := json.Marshal(payload)
	if err != nil {
		return nil, err
	}
	resp, data, err := c.do(ctx, http.MethodPost, body)
	if err != nil {
		return nil, err
	}
	msg, err := decodeRPCResponse(resp.Header.Get("Content-Type"), data, id)
	if err != nil {
		return nil, err
	}
	if msg.Error != nil {
		return nil, msg.Error
	}
	return msg.Result, nil
}

func (c *rpcClient) notify(ctx context.Context, method string, params any) error {
	payload := struct {
		JSONRPC string `json:"jsonrpc"`
		Method  string `json:"method"`
		Params  any    `json:"params,omitempty"`
	}{JSONRPC: "2.0", Method: method, Params: params}
	body, err := json.Marshal(payload)
	if err != nil {
		return err
	}
	_, _, err = c.do(ctx, http.MethodPost, body)
	return err
}

func (c *rpcClient) deleteSession(ctx context.Context) {
	if c.sessionID == "" {
		return
	}
	_, _, _ = c.do(ctx, http.MethodDelete, nil)
}

type serverCaps struct {
	resources bool
	tools     bool
}

func (c *rpcClient) initialize(ctx context.Context) (serverCaps, error) {
	raw, err := c.request(ctx, "initialize", map[string]any{
		"protocolVersion": mcpProtocolVersion,
		"capabilities":    map[string]any{},
		"clientInfo":      map[string]any{"name": "fleetview", "version": "0.1.0"},
	})
	if err != nil {
		return serverCaps{}, err
	}
	var result struct {
		ProtocolVersion string                     `json:"protocolVersion"`
		Capabilities    map[string]json.RawMessage `json:"capabilities"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return serverCaps{}, &protocolError{msg: "invalid initialize result"}
	}
	if result.ProtocolVersion != "" {
		c.protocolVersion = result.ProtocolVersion
	} else {
		c.protocolVersion = mcpProtocolVersion
	}
	if err := c.notify(ctx, "notifications/initialized", map[string]any{}); err != nil {
		if isSession404(err) {
			return serverCaps{}, &setupSession404Error{err: err}
		}
		return serverCaps{}, err
	}
	return serverCaps{
		resources: hasCapability(result.Capabilities, "resources"),
		tools:     hasCapability(result.Capabilities, "tools"),
	}, nil
}

func hasCapability(caps map[string]json.RawMessage, name string) bool {
	raw, ok := caps[name]
	if !ok {
		return false
	}
	s := strings.TrimSpace(string(raw))
	return s != "" && s != "null"
}

func (c *rpcClient) callToolText(ctx context.Context, name string, args map[string]any) (string, error) {
	raw, err := c.request(ctx, "tools/call", map[string]any{"name": name, "arguments": args})
	if err != nil {
		return "", err
	}
	var result struct {
		Content []struct {
			Type string `json:"type"`
			Text string `json:"text"`
		} `json:"content"`
		IsError bool `json:"isError"`
	}
	if err := json.Unmarshal(raw, &result); err != nil {
		return "", &protocolError{msg: "invalid tools/call result"}
	}
	if result.IsError {
		return "", &protocolError{msg: "tool " + name + " returned an error"}
	}
	for _, item := range result.Content {
		if item.Type == "text" || item.Type == "" {
			if item.Text != "" {
				return item.Text, nil
			}
		}
	}
	return "", &protocolError{msg: "tools/call returned no text content"}
}

func (c *rpcClient) readStatus(ctx context.Context, caps serverCaps) ([]byte, error) {
	if caps.resources {
		raw, err := c.request(ctx, "resources/read", map[string]any{"uri": "status://self"})
		if err == nil {
			var result struct {
				Contents []struct {
					URI      string `json:"uri"`
					MIMEType string `json:"mimeType"`
					Text     string `json:"text"`
				} `json:"contents"`
			}
			if jsonErr := json.Unmarshal(raw, &result); jsonErr != nil {
				return nil, &protocolError{msg: "invalid resources/read result"}
			}
			for _, item := range result.Contents {
				if item.Text != "" {
					return []byte(item.Text), nil
				}
			}
			return nil, &protocolError{msg: "resources/read returned no content"}
		}
		var rpcErr *rpcError
		if !errors.As(err, &rpcErr) || rpcErr.Code != -32601 {
			return nil, err
		}
	}
	text, err := c.callToolText(ctx, "get_status", map[string]any{})
	if err != nil {
		return nil, err
	}
	return []byte(text), nil
}

func decodeRPCResponse(contentType string, body []byte, id int) (*rpcResponse, error) {
	mediaType := ""
	if contentType != "" {
		if mt, _, err := mime.ParseMediaType(contentType); err == nil {
			mediaType = strings.ToLower(mt)
		}
	}
	if mediaType == "text/event-stream" {
		return decodeSSE(body, id)
	}
	if mediaType == "application/json" || mediaType == "" || strings.HasPrefix(mediaType, "application/") {
		msg := new(rpcResponse)
		if err := json.Unmarshal(body, msg); err != nil {
			return nil, &protocolError{msg: "invalid JSON-RPC response"}
		}
		if !responseIDMatches(msg.ID, id) {
			return nil, &protocolError{msg: "JSON-RPC response id mismatch"}
		}
		return msg, nil
	}
	return nil, &protocolError{msg: "unsupported response content type"}
}

func decodeSSE(body []byte, id int) (*rpcResponse, error) {
	text := strings.ReplaceAll(string(body), "\r\n", "\n")
	text = strings.ReplaceAll(text, "\r", "\n")
	var dataLines []string
	flush := func() (*rpcResponse, bool) {
		if len(dataLines) == 0 {
			return nil, false
		}
		payload := strings.Join(dataLines, "\n")
		dataLines = nil
		var msg rpcResponse
		if err := json.Unmarshal([]byte(payload), &msg); err != nil {
			return nil, false
		}
		if responseIDMatches(msg.ID, id) {
			return &msg, true
		}
		return nil, false
	}
	for _, line := range strings.Split(text, "\n") {
		if line == "" {
			if msg, ok := flush(); ok {
				return msg, nil
			}
			continue
		}
		if strings.HasPrefix(line, ":") {
			continue
		}
		if strings.HasPrefix(line, "data:") {
			data := line[len("data:"):]
			if strings.HasPrefix(data, " ") {
				data = data[1:]
			}
			dataLines = append(dataLines, data)
		}
	}
	if msg, ok := flush(); ok {
		return msg, nil
	}
	return nil, &protocolError{msg: "SSE response did not contain the expected JSON-RPC response"}
}

func responseIDMatches(raw json.RawMessage, id int) bool {
	if len(raw) == 0 {
		return false
	}
	var got int
	if err := json.Unmarshal(raw, &got); err == nil {
		return got == id
	}
	return strings.Trim(strings.TrimSpace(string(raw)), `"`) == strconv.Itoa(id)
}

func parseRetryAfter(value string) time.Duration {
	value = strings.TrimSpace(value)
	if value == "" {
		return -1
	}
	digits := true
	for i := 0; i < len(value); i++ {
		if value[i] < '0' || value[i] > '9' {
			digits = false
			break
		}
	}
	if digits {
		secs, err := strconv.ParseInt(value, 10, 64)
		if err != nil || secs > 9_000_000_000 {
			return -1
		}
		return time.Duration(secs) * time.Second
	}
	if t, err := http.ParseTime(value); err == nil {
		d := time.Until(t)
		if d < 0 {
			return 0
		}
		return d
	}
	return -1
}

func sleepContext(ctx context.Context, d time.Duration) bool {
	if d <= 0 {
		return ctx.Err() == nil
	}
	timer := time.NewTimer(d)
	defer timer.Stop()
	select {
	case <-ctx.Done():
		return false
	case <-timer.C:
		return true
	}
}
