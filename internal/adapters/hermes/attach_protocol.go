package hermes

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"fmt"
	"os"
)

// shimHello is the mandatory first line on the private shim v1 channel in
// attach mode.
type shimHello struct {
	Type           string `json:"type"`
	V              int    `json:"v"`
	AgentID        string `json:"agent_id"`
	PID            int    `json:"pid"`
	HarnessVersion string `json:"harness_version"`
	PluginVersion  string `json:"plugin_version"`
	ShimToken      string `json:"shim_token"`
}

// shimPrelude is the TCP shim's preliminary PID line. It is sent after the
// transport token and before shim_hello so the observer can capture T0 before
// reading any shim_hello bytes, even in token identity mode.
type shimPrelude struct {
	Type string `json:"type"`
	V    int    `json:"v"`
	PID  int    `json:"pid"`
}

type shimPing struct {
	Type    string `json:"type"`
	Seq     *int64 `json:"seq"`
	Dropped int64  `json:"dropped,omitempty"`
}

type shimWelcome struct {
	Type             string `json:"type"`
	V                int    `json:"v"`
	ObserverInstance string `json:"observer_instance"`
	Bound            bool   `json:"bound"`
}

type shimReject struct {
	Type   string `json:"type"`
	V      int    `json:"v"`
	Reason string `json:"reason"`
}

const (
	shimRejectIdentity = "identity"
	shimRejectConflict = "conflict"
	shimRejectToken    = "token"
	shimRejectVersion  = "version"
)

func parseShimHello(line []byte) (shimHello, error) {
	var h shimHello
	if err := json.Unmarshal(line, &h); err != nil {
		return h, fmt.Errorf("invalid shim hello json")
	}
	if h.Type != "shim_hello" {
		return h, errors.New("missing shim_hello type")
	}
	return h, nil
}

func parseShimPrelude(line []byte) (shimPrelude, error) {
	var p shimPrelude
	if err := json.Unmarshal(line, &p); err != nil {
		return p, fmt.Errorf("invalid shim pid prelude json")
	}
	if p.Type != "shim_pid" {
		return p, errors.New("missing shim_pid type")
	}
	if p.V != AttachRecordVersion || p.PID <= 0 {
		return p, errors.New("invalid shim pid prelude")
	}
	return p, nil
}

func validateShimHello(h shimHello, agentID string, peerPID int, token string) string {
	if h.V != AttachRecordVersion {
		return shimRejectVersion
	}
	if h.AgentID == "" || h.AgentID != agentID {
		return shimRejectIdentity
	}
	if h.PID <= 0 || h.PID != peerPID {
		return shimRejectIdentity
	}
	if !validShimToken(h.ShimToken) || !validShimToken(token) ||
		subtle.ConstantTimeCompare([]byte(h.ShimToken), []byte(token)) != 1 {
		return shimRejectToken
	}
	return ""
}

// validShimToken enforces the 64-hex-character (256-bit) shim token format.
func validShimToken(token string) bool {
	if len(token) != 64 {
		return false
	}
	for i := 0; i < len(token); i++ {
		c := token[i]
		if (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F') {
			continue
		}
		return false
	}
	return true
}

func shimRejectReasonForAgent(h shimHello) bool {
	return h.Type == "shim_hello"
}

func currentPID() int { return os.Getpid() }
