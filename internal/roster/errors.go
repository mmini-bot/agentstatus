// Package roster implements the version 1 roster document format, its
// canonical encoding, and roster verification as specified in
// docs/roster-spec.md. It is written from the specification and does not
// import any other project code.
package roster

import "errors"

// Stable error codes from section 3.10 and the rest of the specification.
const (
	CodeParseError        = "parse_error"
	CodeDuplicateMember   = "duplicate_member"
	CodeNoncanonical      = "noncanonical"
	CodeUnknownMember     = "unknown_member"
	CodeSchema            = "schema"
	CodeBadKID            = "bad_kid"
	CodeInconsistent      = "inconsistent"
	CodeUnknownKID        = "unknown_kid"
	CodeBadSignature      = "bad_signature"
	CodeThresholdNotMet   = "threshold_not_met"
	CodeNotYetValid       = "not_yet_valid"
	CodeExpired           = "expired"
	CodeSeqRegression     = "seq_regression"
	CodeFork              = "fork"
	CodeRevocationDropped = "revocation_dropped"
	CodeNoRoster          = "no_roster"
	CodeRosterExpired     = "roster_expired"
	CodeRosterNotYetValid = "roster_not_yet_valid"
	CodeRosterFork        = "roster_fork"
	CodeIOError           = "io_error"
	CodeTooLarge          = "too_large"
	CodeNoAnchor          = "no_anchor"
	CodeBadConfig         = "bad_config"
	CodeMalformedRequest  = "malformed_request"
)

// Error is a typed roster error carrying a stable machine-readable code.
type Error struct {
	Code    string
	Message string
	// Have and Need are populated for threshold_not_met when known.
	Have int
	Need int
}

// Error returns the code and a short diagnostic message. It never includes
// private key material.
func (e *Error) Error() string {
	if e == nil {
		return ""
	}
	if e.Message == "" {
		return e.Code
	}
	return e.Code + ": " + e.Message
}

// NewError constructs a typed roster error.
func NewError(code, message string) *Error {
	return &Error{Code: code, Message: message}
}

// ErrorCode extracts the stable code from err, or the empty string when err is
// not a roster error.
func ErrorCode(err error) string {
	var re *Error
	if errors.As(err, &re) {
		return re.Code
	}
	return ""
}

// ThresholdError builds a threshold_not_met error with the observed counts.
func ThresholdError(have, need int, msg string) *Error {
	return &Error{Code: CodeThresholdNotMet, Message: msg, Have: have, Need: need}
}
