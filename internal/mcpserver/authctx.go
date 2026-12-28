package mcpserver

import (
	"encoding/base64"
	"encoding/json"
	"time"

	"github.com/mmini-bot/agentstatus/internal/policy"
)

// internalAuthHeader carries the already-authenticated caller information
// from the HTTP transport layer to the MCP handlers for the specific request.
// A stateful MCP session reuses one JSON-RPC connection across HTTP requests,
// so the connection's root context carries the initialize request's auth
// values. This header gives each message its own request auth context. It is
// overwritten by the server after authentication and is never signed or
// trusted from the client.
const internalAuthHeader = "Agentstatus-Internal-Auth"

type authInfoWire struct {
	PrincipalID string    `json:"principal_id"`
	Holder      bool      `json:"holder"`
	NotAfter    time.Time `json:"not_after"`
	Level       int       `json:"level"`
	Until       time.Time `json:"until"`
	Backend     string    `json:"backend"`
	Cred        string    `json:"cred"`
	Key         string    `json:"key"`
	Audience    string    `json:"audience"`
	TokenHash   []byte    `json:"token_hash"`
}

func encodeAuthInfo(info authInfo) string {
	w := authInfoWire{
		PrincipalID: info.principal.ID,
		Holder:      info.principal.Holder,
		NotAfter:    info.principal.NotAfter,
		Level:       int(info.level),
		Until:       info.until,
		Backend:     info.binding.Backend,
		Cred:        info.binding.Cred,
		Key:         info.binding.Key,
		TokenHash:   append([]byte(nil), info.binding.TokenHash[:]...),
	}
	data, err := json.Marshal(w)
	if err != nil {
		return ""
	}
	return base64.RawURLEncoding.EncodeToString(data)
}

func decodeAuthInfo(s string) (authInfo, bool) {
	if s == "" {
		return authInfo{}, false
	}
	data, err := base64.RawURLEncoding.DecodeString(s)
	if err != nil {
		return authInfo{}, false
	}
	var w authInfoWire
	if err := json.Unmarshal(data, &w); err != nil {
		return authInfo{}, false
	}
	var hash [32]byte
	if len(w.TokenHash) == len(hash) {
		copy(hash[:], w.TokenHash)
	}
	info := authInfo{
		principal: policy.Principal{ID: w.PrincipalID, Holder: w.Holder, NotAfter: w.NotAfter},
		level:     policy.Level(w.Level),
		until:     w.Until,
		binding: policy.Binding{
			Backend:   w.Backend,
			Principal: w.PrincipalID,
			Cred:      w.Cred,
			Key:       w.Key,
			TokenHash: hash,
		},
	}
	if !info.level.Valid() {
		info.level = policy.LevelNone
	}
	return info, true
}
