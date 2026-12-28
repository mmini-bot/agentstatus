package roster

import "errors"

// Stable error codes from section 3.10 and the rest of the specification.
const (
	// CodeParseError is returned for malformed JSON input.
	CodeParseError = "parse_error"
	// CodeDuplicateMember is returned for a repeated object member.
	CodeDuplicateMember = "duplicate_member"
	// CodeNoncanonical is returned for non-canonical encodings or ordering.
	CodeNoncanonical = "noncanonical"
	// CodeUnknownMember is returned for an unknown roster member.
	CodeUnknownMember = "unknown_member"
	// CodeSchema is returned for a schema or value grammar violation.
	CodeSchema = "schema"
	// CodeBadKID is returned when a key id does not derive from its key.
	CodeBadKID = "bad_kid"
	// CodeInconsistent is returned for a structural consistency violation.
	CodeInconsistent = "inconsistent"
	// CodeUnknownKID is returned when a signature kid is not in signing_keys.
	CodeUnknownKID = "unknown_kid"
	// CodeBadSignature is returned when roster signature verification fails.
	CodeBadSignature = "bad_signature"
	// CodeThresholdNotMet is returned when a signing threshold is not met.
	CodeThresholdNotMet = "threshold_not_met"
	// CodeNotYetValid is returned before a roster validity window starts.
	CodeNotYetValid = "not_yet_valid"
	// CodeExpired is returned after a roster validity window ends.
	CodeExpired = "expired"
	// CodeSeqRegression is returned for a lower sequence or earlier history.
	CodeSeqRegression = "seq_regression"
	// CodeFork is returned for a conflicting roster at the same sequence.
	CodeFork = "fork"
	// CodeRevocationDropped is returned when a revocation is dropped.
	CodeRevocationDropped = "revocation_dropped"
	// CodeNoRoster is returned when no roster is currently held.
	CodeNoRoster = "no_roster"
	// CodeRosterExpired is returned when the current roster has expired.
	CodeRosterExpired = "roster_expired"
	// CodeRosterNotYetValid is returned before the current roster starts.
	CodeRosterNotYetValid = "roster_not_yet_valid"
	// CodeRosterFork is returned while fail-closed fork state is active.
	CodeRosterFork = "roster_fork"
	// CodeIOError is returned for an unreadable roster or anchor file.
	CodeIOError = "io_error"
	// CodeTooLarge is returned for a file above the 8 MiB limit.
	CodeTooLarge = "too_large"
	// CodeNoAnchor is returned when no usable anchor is configured.
	CodeNoAnchor = "no_anchor"
	// CodeBadConfig is returned for an invalid local configuration.
	CodeBadConfig = "bad_config"
	// CodeMalformedRequest is returned for input that cannot be signed.
	CodeMalformedRequest = "malformed_request"
)

// Error is a typed roster error carrying a stable machine-readable code.
type Error struct {
	// Code is the stable machine-readable error code.
	Code string
	// Message is a short diagnostic message that never contains private keys.
	Message string
	// Have is the observed signature count for threshold_not_met.
	Have int
	// Need is the required signature count for threshold_not_met.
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
	var coded interface{ ErrorCode() string }
	if errors.As(err, &coded) {
		return coded.ErrorCode()
	}
	return ""
}

// ThresholdError builds a threshold_not_met error with the observed counts.
func ThresholdError(have, need int, msg string) *Error {
	return &Error{Code: CodeThresholdNotMet, Message: msg, Have: have, Need: need}
}
