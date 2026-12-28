// Package roster is a compatibility wrapper around the public roster package
// for code and tests kept inside the internal tree. New code should import
// github.com/mmini-bot/agentstatus/roster directly.
package roster

import (
	"crypto/ed25519"

	pub "github.com/mmini-bot/agentstatus/roster"
	"github.com/mmini-bot/agentstatus/rosterauth"
)

// Exported error codes.
const (
	CodeParseError        = pub.CodeParseError
	CodeDuplicateMember   = pub.CodeDuplicateMember
	CodeNoncanonical      = pub.CodeNoncanonical
	CodeUnknownMember     = pub.CodeUnknownMember
	CodeSchema            = pub.CodeSchema
	CodeBadKID            = pub.CodeBadKID
	CodeInconsistent      = pub.CodeInconsistent
	CodeUnknownKID        = pub.CodeUnknownKID
	CodeBadSignature      = pub.CodeBadSignature
	CodeThresholdNotMet   = pub.CodeThresholdNotMet
	CodeNotYetValid       = pub.CodeNotYetValid
	CodeExpired           = pub.CodeExpired
	CodeSeqRegression     = pub.CodeSeqRegression
	CodeFork              = pub.CodeFork
	CodeRevocationDropped = pub.CodeRevocationDropped
	CodeNoRoster          = pub.CodeNoRoster
	CodeRosterExpired     = pub.CodeRosterExpired
	CodeRosterNotYetValid = pub.CodeRosterNotYetValid
	CodeRosterFork        = pub.CodeRosterFork
	CodeIOError           = pub.CodeIOError
	CodeTooLarge          = pub.CodeTooLarge
	CodeNoAnchor          = pub.CodeNoAnchor
	CodeBadConfig         = pub.CodeBadConfig
	CodeMalformedRequest  = pub.CodeMalformedRequest
)

// Exported roster constants.
const (
	Version         = pub.Version
	MaxFileSize     = pub.MaxFileSize
	MaxSequence     = pub.MaxSequence
	MaxValidity     = pub.MaxValidity
	TimestampLayout = pub.TimestampLayout
	RosterDomain    = pub.RosterDomain
	RequestDomain   = pub.RequestDomain
)

// Exported roster types.
type (
	Agent                  = pub.Agent
	Anchor                 = pub.Anchor
	Credential             = pub.Credential
	Draft                  = pub.Draft
	DraftRevokedCredential = pub.DraftRevokedCredential
	DraftRevokedKey        = pub.DraftRevokedKey
	Error                  = pub.Error
	KeyPair                = pub.KeyPair
	Node                   = pub.Node
	RevokedCredential      = pub.RevokedCredential
	RevokedKey             = pub.RevokedKey
	Roster                 = pub.Roster
	Signature              = pub.Signature
	SigningKey             = pub.SigningKey
	Snapshot               = pub.Snapshot
	Verifier               = pub.Verifier
	VerifierState          = pub.VerifierState
)

// Exported roster functions.
var (
	AnchorFromSnapshot       = pub.AnchorFromSnapshot
	CanonicalAnchorBytes     = pub.CanonicalAnchorBytes
	CanonicalRosterBytes     = pub.CanonicalRosterBytes
	CanonicalizeDraft        = pub.CanonicalizeDraft
	CanonicalizeRoster       = pub.CanonicalizeRoster
	EncodeDraft              = pub.EncodeDraft
	EncodeRoster             = pub.EncodeRoster
	ErrorCode                = pub.ErrorCode
	FormatPrivateKeyFile     = pub.FormatPrivateKeyFile
	FormatPublicKeyFile      = pub.FormatPublicKeyFile
	FormatTimestamp          = pub.FormatTimestamp
	GenerateKey              = pub.GenerateKey
	KeyID                    = pub.KeyID
	KeyPairFromSeed          = pub.KeyPairFromSeed
	ListenHost               = pub.ListenHost
	NewError                 = pub.NewError
	NewSnapshotFromRoster    = pub.NewSnapshotFromRoster
	NewVerifier              = pub.NewVerifier
	ParseAnchor              = pub.ParseAnchor
	ParseDraft               = pub.ParseDraft
	ParseListenAddress       = pub.ParseListenAddress
	ParsePrivateKeyFile      = pub.ParsePrivateKeyFile
	ParsePublicKeyFile       = pub.ParsePublicKeyFile
	ParsePublicKeyText       = pub.ParsePublicKeyText
	ParseRoster              = pub.ParseRoster
	ParseTimestamp           = pub.ParseTimestamp
	PublicKeyText            = pub.PublicKeyText
	RosterSigningBytes       = pub.RosterSigningBytes
	SHA256Hex                = pub.SHA256Hex
	Sign                     = pub.Sign
	SignRoster               = pub.SignRoster
	SnapshotFromBytes        = pub.SnapshotFromBytes
	SortedSignatures         = pub.SortedSignatures
	ThresholdError           = pub.ThresholdError
	ValidAgentID             = pub.ValidAgentID
	ValidCredentialID        = pub.ValidCredentialID
	ValidHexDigest           = pub.ValidHexDigest
	ValidKID                 = pub.ValidKID
	ValidNodeID              = pub.ValidNodeID
	ValidNonce               = pub.ValidNonce
	ValidRole                = pub.ValidRole
	ValidScope               = pub.ValidScope
	ValidSignatureHex        = pub.ValidSignatureHex
	ValidateDraft            = pub.ValidateDraft
	ValidateRosterForSigning = pub.ValidateRosterForSigning
	ValidateSuccessorHistory = pub.ValidateSuccessorHistory
	VerifySignature          = pub.VerifySignature
)

// RequestInput aliases the public request signing input.
type RequestInput = rosterauth.RequestInput

// RequestSigningBytes forwards to the public request signer.
func RequestSigningBytes(in RequestInput) ([]byte, error) {
	return rosterauth.RequestSigningBytes(in)
}

// SignRequestHeader forwards to the public request signer.
func SignRequestHeader(priv ed25519.PrivateKey, in RequestInput) (string, error) {
	return rosterauth.SignRequestHeader(priv, in)
}

// encodeRoster preserves the internal test helper used by the M4 tests.
func encodeRoster(r *Roster, includeSignatures bool) ([]byte, error) {
	return pub.EncodeRoster(r, includeSignatures)
}
