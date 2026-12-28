// Package redact implements reject-don't-mask detection of secrets in free
// text. Detectors run on normalized text (Unicode NFKC, zero-width removal,
// collapsed whitespace, percent decoding, and one level of base64 decoding of
// candidate runs) using Go's linear-time regexp engine.
package redact

import (
	"encoding/base64"
	"errors"
	"fmt"
	"math"
	"regexp"
	"strings"
	"unicode"
	"unicode/utf8"
)

// Default detector tuning values.
const (
	DefaultHighEntropyThreshold = 4.5
	DefaultHighEntropyMinLength = 24
	DefaultLongBase64MinLength  = 40
	DefaultLongHexMinLength     = 32
)

// Config configures a Redactor. Zero values select the defaults.
type Config struct {
	// HighEntropyThreshold is the minimum Shannon entropy in bits per
	// character for a run to be treated as a secret.
	HighEntropyThreshold float64
	// HighEntropyMinLength is the minimum run length for the entropy
	// detector.
	HighEntropyMinLength int
	// LongBase64MinLength is the minimum length of a base64-shaped blob.
	LongBase64MinLength int
	// LongHexMinLength is the minimum length of a hex blob.
	LongHexMinLength int
	// EmailAllowlist lists domains whose email addresses are accepted. An
	// empty list rejects every email address.
	EmailAllowlist []string
	// OperatorPatterns are extra RE2 regular expressions that always reject
	// a matching field.
	OperatorPatterns []string
}

// DefaultConfig returns the built-in detector configuration.
func DefaultConfig() Config {
	return Config{
		HighEntropyThreshold: DefaultHighEntropyThreshold,
		HighEntropyMinLength: DefaultHighEntropyMinLength,
		LongBase64MinLength:  DefaultLongBase64MinLength,
		LongHexMinLength:     DefaultLongHexMinLength,
	}
}

// ScanResult is the outcome of scanning one field value. Detector names a
// detector that matched; it never contains field content.
type ScanResult struct {
	Rejected bool
	Detector string
}

// Redactor is a compiled detector set. It is safe for concurrent use.
type Redactor struct {
	cfg            Config
	allowlist      []string
	operatorRegexp []*regexp.Regexp
}

var (
	privateKeyHeaderRe = regexp.MustCompile(`(?i)-----BEGIN[A-Z0-9 ]*PRIVATE ?KEY`)
	privateKeyExtraRe  = regexp.MustCompile(`(?i)\b(?:putty-user-key-file-[0-9]|ssh2 encrypted private key)\b`)

	apiKeyRegexps = []struct {
		name string
		re   *regexp.Regexp
	}{
		{"api_key", regexp.MustCompile(`(?i)\bsk-(?:ant-)?[a-z0-9_-]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\b(?:sk|pk|rk)_(?:live|test)_[a-z0-9]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\b(?:ghp|gho|ghu|ghs|ghr|github_pat)_[a-z0-9_]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\b(?:akia|asia|aida|aroa|aipa|anpa|anva)[a-z0-9]{16}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bxox[a-z]-[a-z0-9-]{10,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\baiza[a-z0-9_-]{20,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bya29\.[a-z0-9_-]{20,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bsg\.[a-z0-9_-]{16,}\.[a-z0-9_-]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bnpm_[a-z0-9]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bpypi-[a-z0-9_-]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bglpat-[a-z0-9_-]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bdop_v1_[a-z0-9]{32,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bsk[0-9a-f]{32}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bkey-[0-9a-f]{32}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bheroku_[a-z0-9]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bhf_[a-z0-9]{20,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bxai-[a-z0-9]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bwhsec_[a-z0-9]{16,}\b`)},
		{"api_key", regexp.MustCompile(`(?i)\bbearer\s+[a-z0-9._~+/=-]{24,}`)},
	}
	credentialAssignmentRe = regexp.MustCompile(`(?i)\b(?:api[_-]?key|apikey|secret(?:[_-]?key)?|access[_-]?token|auth[_-]?token|client[_-]?secret|private[_-]?key|password|passwd|pwd|account[_-]?key|aws[_-]?secret[_-]?access[_-]?key)\b\s*[:=]\s*["']?([a-z0-9+/=._-]{8,})`)

	jwtRe           = regexp.MustCompile(`(?i)\beyj[a-z0-9_-]{2,}\.[a-z0-9_-]{2,}\.[a-z0-9_-]{2,}\b`)
	credentialURLRe = regexp.MustCompile(`(?i)\b[a-z][a-z0-9+.-]*://[^/\s:@]*(?:%3a[^\s@]*(?:@|%40)|:[^/\s/@]*(?:@|%40))`)
	emailRe         = regexp.MustCompile(`(?i)[a-z0-9.!#$%&'*+/=?^_{|}~-]+@([a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+)`)

	base64RunRe     = regexp.MustCompile(`[A-Za-z0-9+/]{20,}={0,2}`)
	base64URLRunRe  = regexp.MustCompile(`[A-Za-z0-9_-]{20,}`)
	base64Candidate = regexp.MustCompile(`[A-Za-z0-9+/_-]{8,}={0,2}`)
)

// New compiles a Redactor from cfg. Invalid operator patterns return an
// error.
func New(cfg Config) (*Redactor, error) {
	if cfg.HighEntropyThreshold <= 0 {
		cfg.HighEntropyThreshold = DefaultHighEntropyThreshold
	}
	if math.IsNaN(cfg.HighEntropyThreshold) || math.IsInf(cfg.HighEntropyThreshold, 0) {
		return nil, errors.New("redact: high entropy threshold must be finite")
	}
	if cfg.HighEntropyMinLength <= 0 {
		cfg.HighEntropyMinLength = DefaultHighEntropyMinLength
	}
	if cfg.LongBase64MinLength <= 0 {
		cfg.LongBase64MinLength = DefaultLongBase64MinLength
	}
	if cfg.LongHexMinLength <= 0 {
		cfg.LongHexMinLength = DefaultLongHexMinLength
	}
	r := &Redactor{cfg: cfg}
	for _, d := range cfg.EmailAllowlist {
		d = strings.ToLower(strings.TrimSpace(d))
		d = strings.TrimPrefix(d, "@")
		d = strings.TrimSuffix(d, ".")
		if d != "" {
			r.allowlist = append(r.allowlist, d)
		}
	}
	for _, p := range cfg.OperatorPatterns {
		re, err := regexp.Compile(p)
		if err != nil {
			return nil, fmt.Errorf("redact: invalid operator pattern: %w", err)
		}
		r.operatorRegexp = append(r.operatorRegexp, re)
	}
	return r, nil
}

// Default returns a Redactor with the default configuration.
func Default() *Redactor {
	r, err := New(DefaultConfig())
	if err != nil {
		panic(err)
	}
	return r
}

// Config returns the effective configuration.
func (r *Redactor) Config() Config { return r.cfg }

// Reject reports whether text must be rejected as a whole field.
func (r *Redactor) Reject(text string) bool {
	return r.Scan(text).Rejected
}

// Scan runs all detectors against text and returns the first detector match.
func (r *Redactor) Scan(text string) ScanResult {
	if r == nil {
		r = Default()
	}
	stages := normalizeStages(text)
	if len(stages) == 0 {
		return ScanResult{}
	}
	views := r.buildViews(stages)
	for _, v := range views {
		if det := r.scanView(v); det != "" {
			return ScanResult{Rejected: true, Detector: det}
		}
	}
	return ScanResult{}
}

func (r *Redactor) buildViews(stages []string) []string {
	views := make([]string, 0, len(stages)*8)
	seen := make(map[string]struct{})
	add := func(text string) {
		if text == "" {
			return
		}
		if _, ok := seen[text]; ok {
			return
		}
		seen[text] = struct{}{}
		views = append(views, text)
	}

	baseViews, joinedSources := buildBoundaryViews(stages, add)

	// One level of base64 decoding of candidate runs from every base view and
	// split-joined fragment so encoded content split across lines or spaces is
	// still decoded.
	seenRuns := make(map[string]struct{})
	decodeSources := make([]string, 0, len(baseViews)+len(joinedSources))
	decodeSources = append(decodeSources, baseViews...)
	decodeSources = append(decodeSources, joinedSources...)
	for _, src := range decodeSources {
		for _, run := range base64Candidate.FindAllString(src, -1) {
			if _, ok := seenRuns[run]; ok {
				continue
			}
			seenRuns[run] = struct{}{}
			decoded, ok := decodeBase64Candidate(run)
			if !ok {
				continue
			}
			decStages := normalizeStages(decoded)
			if len(decStages) == 0 {
				continue
			}
			// Apply the same normalization stages and boundary-preserving
			// views to decoded content, without decoding candidate runs a
			// second time.
			buildBoundaryViews(decStages, add)
		}
	}
	return views
}

// buildBoundaryViews adds normalization, line-folded, and split-joined views
// for the supplied stages. Keyword boundaries are kept as prefixes with a
// separator while fragments are rejoined. It returns the base views and joined
// candidates that may be inspected for one-level base64 decoding.
func buildBoundaryViews(stages []string, add func(string)) (baseViews, joinedSources []string) {
	if len(stages) == 0 {
		return nil, nil
	}
	// The fully decoded, whitespace-collapsed form is added first to keep the
	// historical detector precedence.
	add(collapseSpace(stages[len(stages)-1]))

	baseViews = make([]string, 0, len(stages)*3)
	addStage := func(stage string) {
		for _, variant := range []string{
			collapseSpace(stage),
			collapseSpace(foldLinesPreserveSpaces(stage)),
			collapseSpace(foldLinesTrimEdges(stage)),
		} {
			if variant == "" {
				continue
			}
			add(variant)
			baseViews = append(baseViews, variant)
		}
	}
	addStage(stages[len(stages)-1])
	for i := len(stages) - 2; i >= 0; i-- {
		addStage(stages[i])
	}

	const (
		maxJoinTokens        = 12
		maxKeywordJoinTokens = 128
	)
	for _, src := range baseViews {
		tokens := strings.Fields(src)

		// Join runs of adjacent fragment-like tokens split across spaces.
		// Preceding tokens remain as context for keyword-prefixed detectors
		// such as Bearer or assignment forms.
		for runStart := 0; runStart < len(tokens); {
			if !splitFragmentToken(tokens[runStart]) {
				runStart++
				continue
			}
			runEnd := runStart + 1
			for runEnd < len(tokens) && splitFragmentToken(tokens[runEnd]) {
				runEnd++
			}
			if runEnd-runStart < 2 {
				runStart = runEnd
				continue
			}
			for i := runStart; i < runEnd-1; i++ {
				prefixStart := i - 2
				if prefixStart < 0 {
					prefixStart = 0
				}
				prefix := strings.Join(tokens[prefixStart:i], " ")
				joined := tokens[i]
				for j := i + 1; j < runEnd && j-i < maxJoinTokens; j++ {
					joined += tokens[j]
					joinedSources = append(joinedSources, joined)
					candidate := joined
					if prefix != "" {
						candidate = prefix + " " + joined
					}
					add(candidate)
				}
			}
			runStart = runEnd
		}

		// Keyword-anchored split candidates rejoin arbitrary following
		// fragments regardless of their character diversity while keeping the
		// keyword as a separate, space-delimited prefix.
		for k := 0; k < len(tokens); k++ {
			for _, anchor := range keywordAnchorsInToken(tokens[k]) {
				separator := " = "
				if anchor.bearer {
					separator = " "
				}
				if anchor.inline != "" {
					joinedSources = append(joinedSources, anchor.inline)
					add(anchor.keyword + separator + anchor.inline)
					continue
				}
				valueStart := k + 1
				for valueStart < len(tokens) && isAssignmentSeparator(tokens[valueStart]) {
					valueStart++
				}
				if valueStart >= len(tokens) {
					continue
				}
				joined := ""
				fragments := 0
				for j := valueStart; j < len(tokens) && fragments < maxKeywordJoinTokens; j++ {
					if isAssignmentSeparator(tokens[j]) {
						break
					}
					tok := tokens[j]
					trimmed, punct := trimSentencePunctuation(tok)
					if punct {
						if trimmed != "" {
							joined += trimmed
							fragments++
							joinedSources = append(joinedSources, joined)
							add(anchor.keyword + separator + joined)
						}
						break
					}
					joined += tok
					fragments++
					joinedSources = append(joinedSources, joined)
					add(anchor.keyword + separator + joined)
				}
			}
		}
	}
	return baseViews, joinedSources
}

func splitFragmentToken(tok string) bool {
	if tok == "" || strings.Contains(tok, "://") {
		return false
	}
	if at := strings.IndexByte(tok, '@'); at > 0 && strings.Contains(tok[at+1:], ".") {
		// A complete email token must not be glued to its neighbouring word.
		return false
	}
	if plainWordWithTrailingPunct(tok) {
		// A trailing sentence mark on an ordinary word is a prose boundary,
		// not a credential symbol to glue across.
		return false
	}
	if plainCaseWord(tok) && len(tok) >= 3 {
		// Plain lowercase or uppercase words are prose, not credential
		// fragments, regardless of length.
		return false
	}
	if onlySentencePunctuation(tok) {
		return false
	}
	hasUpper, hasLower, digit, symbol := tokenCharacterClasses(tok)
	if digit || symbol || (hasUpper && hasLower) {
		return true
	}
	// Long tokens are still treated as credential-like fragments.
	if len(tok) >= 4 {
		return true
	}
	return strings.ContainsAny(tok, "@-")
}

func onlySentencePunctuation(tok string) bool {
	if tok == "" {
		return false
	}
	for i := 0; i < len(tok); i++ {
		switch tok[i] {
		case '.', ',', ';', ':', '!', '?':
		default:
			return false
		}
	}
	return true
}

func tokenCharacterClasses(tok string) (hasUpper, hasLower, digit, symbol bool) {
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		case c >= '0' && c <= '9':
			digit = true
		default:
			symbol = true
		}
	}
	return hasUpper, hasLower, digit, symbol
}

func plainCaseWord(tok string) bool {
	if tok == "" {
		return false
	}
	hasUpper := false
	hasLower := false
	for i := 0; i < len(tok); i++ {
		c := tok[i]
		switch {
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		default:
			return false
		}
	}
	return !(hasUpper && hasLower)
}

func plainWordWithTrailingPunct(tok string) bool {
	if len(tok) < 2 {
		return false
	}
	switch tok[len(tok)-1] {
	case '.', ',', ';', ':', '!', '?':
	default:
		return false
	}
	for i := 0; i < len(tok)-1; i++ {
		c := tok[i]
		if !((c >= 'a' && c <= 'z') || (c >= 'A' && c <= 'Z')) {
			return false
		}
	}
	return true
}

type keywordAnchor struct {
	keyword string
	bearer  bool
	inline  string
}

var keywordAnchorSpecs = []struct {
	word   string
	bearer bool
}{
	{"aws_secret_access_key", false},
	{"client_secret", false},
	{"client-secret", false},
	{"access_token", false},
	{"access-token", false},
	{"private_key", false},
	{"private-key", false},
	{"account_key", false},
	{"account-key", false},
	{"secret_key", false},
	{"secret-key", false},
	{"auth_token", false},
	{"auth-token", false},
	{"secretkey", false},
	{"password", false},
	{"api_key", false},
	{"api-key", false},
	{"bearer", true},
	{"apikey", false},
	{"secret", false},
	{"passwd", false},
	{"basic", true},
	{"pwd", false},
}

func keywordAnchorsInToken(raw string) []keywordAnchor {
	var anchors []keywordAnchor
	for p := 0; p < len(raw); p++ {
		if p > 0 && !keywordBoundaryBefore(raw[p-1]) {
			continue
		}
		word := ""
		bearer := false
		for _, spec := range keywordAnchorSpecs {
			if hasKeywordAt(raw, p, spec.word) {
				word = spec.word
				bearer = spec.bearer
				break
			}
		}
		if word == "" {
			continue
		}
		remainder := raw[p+len(word):]
		prefixed := strings.ContainsAny(raw[:p], ":=")
		inline, ok := extractKeywordInline(remainder, prefixed)
		if !ok {
			p += len(word) - 1
			continue
		}
		anchors = append(anchors, keywordAnchor{
			keyword: word,
			bearer:  bearer,
			inline:  inline,
		})
		p += len(word) - 1
	}
	return anchors
}

func keywordBoundaryBefore(c byte) bool {
	if c >= 'a' && c <= 'z' || c >= 'A' && c <= 'Z' || c >= '0' && c <= '9' {
		return false
	}
	return c != '_' && c != '-'
}

func hasKeywordAt(raw string, p int, word string) bool {
	if p < 0 || p+len(word) > len(raw) {
		return false
	}
	for i := 0; i < len(word); i++ {
		c := raw[p+i]
		if c >= 'A' && c <= 'Z' {
			c += 'a' - 'A'
		}
		if c != word[i] {
			return false
		}
	}
	return true
}

func extractKeywordInline(remainder string, prefixed bool) (string, bool) {
	leading := strings.TrimLeft(remainder, ":=\"'`([{<")
	separated := len(leading) != len(remainder)
	trimmed := strings.TrimRight(leading, "\"'`)]}>,.;:!?")
	if trimmed == "" {
		return "", true
	}
	if !separated && !prefixed {
		// A keyword substring glued to a value at the start of a token is
		// usually just an identifier prefix, not a keyword boundary.
		return "", false
	}
	if !separated && len(trimmed) < 8 {
		// Avoid treating ordinary words that merely start with a keyword,
		// such as "bearers" or "secretary", as keyword anchors.
		return "", false
	}
	return trimmed, true
}

func trimSentencePunctuation(tok string) (string, bool) {
	if tok == "" {
		return "", false
	}
	switch tok[len(tok)-1] {
	case '.', ',', ';', ':', '!', '?':
	default:
		return tok, false
	}
	return strings.TrimRight(tok, ".,;:!?"), true
}

func isAssignmentSeparator(tok string) bool {
	return tok == ":" || tok == "="
}

func (r *Redactor) scanView(text string) string {
	if privateKeyHeaderRe.MatchString(text) || privateKeyExtraRe.MatchString(text) {
		return "private_key"
	}
	for _, p := range apiKeyRegexps {
		if p.re.MatchString(text) {
			return "api_key"
		}
	}
	for _, m := range credentialAssignmentRe.FindAllStringSubmatch(text, -1) {
		if len(m) > 1 && credentialValueLooksSecret(m[1]) {
			return "api_key"
		}
	}
	if jwtRe.MatchString(text) {
		return "jwt"
	}
	if credentialURLRe.MatchString(text) {
		return "credential_url"
	}
	if r.hasDisallowedEmail(text) {
		return "email"
	}
	if r.hasHighEntropyRun(text) {
		return "high_entropy"
	}
	if r.hasLongBase64Blob(text) {
		return "long_base64"
	}
	if r.hasLongHexBlob(text) {
		return "long_hex"
	}
	for _, re := range r.operatorRegexp {
		if re.MatchString(text) {
			return "operator_pattern"
		}
	}
	return ""
}

func credentialValueLooksSecret(v string) bool {
	if len(v) < 8 {
		return false
	}
	hasDigit := false
	hasUpper := false
	hasLower := false
	hasSpecial := false
	for _, c := range v {
		switch {
		case c >= '0' && c <= '9':
			hasDigit = true
		case c >= 'A' && c <= 'Z':
			hasUpper = true
		case c >= 'a' && c <= 'z':
			hasLower = true
		default:
			hasSpecial = true
		}
	}
	if hasDigit || hasSpecial || (hasUpper && hasLower) || len(v) >= 12 {
		return true
	}
	return false
}

func (r *Redactor) hasDisallowedEmail(text string) bool {
	for _, m := range emailRe.FindAllStringSubmatch(text, -1) {
		if len(m) < 2 {
			continue
		}
		domain := strings.ToLower(strings.TrimSuffix(m[1], "."))
		if !r.domainAllowed(domain) {
			return true
		}
	}
	return false
}

func (r *Redactor) domainAllowed(domain string) bool {
	for _, allowed := range r.allowlist {
		if domain == allowed || strings.HasSuffix(domain, "."+allowed) {
			return true
		}
	}
	return false
}

func (r *Redactor) hasHighEntropyRun(text string) bool {
	minLen := r.cfg.HighEntropyMinLength
	for _, run := range strings.FieldsFunc(text, func(c rune) bool {
		return !isRunChar(c)
	}) {
		if len(run) < minLen {
			continue
		}
		if shannonEntropy(run) >= r.cfg.HighEntropyThreshold {
			return true
		}
	}
	return false
}

func isRunChar(c rune) bool {
	switch {
	case c >= 'a' && c <= 'z', c >= 'A' && c <= 'Z', c >= '0' && c <= '9':
		return true
	case c == '+' || c == '/' || c == '=' || c == '_' || c == '-':
		return true
	default:
		return false
	}
}

func shannonEntropy(s string) float64 {
	if s == "" {
		return 0
	}
	var counts [256]int
	n := 0
	for i := 0; i < len(s); i++ {
		counts[s[i]]++
		n++
	}
	var h float64
	for _, c := range counts {
		if c == 0 {
			continue
		}
		p := float64(c) / float64(n)
		h -= p * math.Log2(p)
	}
	return h
}

func (r *Redactor) hasLongBase64Blob(text string) bool {
	minLen := r.cfg.LongBase64MinLength
	check := func(run string) bool {
		if len(run) < minLen {
			return false
		}
		return looksLikeBase64Blob(run)
	}
	for _, run := range base64RunRe.FindAllString(text, -1) {
		if check(run) {
			return true
		}
	}
	for _, run := range base64URLRunRe.FindAllString(text, -1) {
		if check(run) {
			return true
		}
	}
	return false
}

func looksLikeBase64Blob(run string) bool {
	var upper, lower, digit int
	hasSymbol := false
	for i := 0; i < len(run); i++ {
		c := run[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digit++
		case c == '+' || c == '/' || c == '=' || c == '-' || c == '_':
			hasSymbol = true
		}
	}
	if hasSymbol || digit > 0 || !(upper > 0 && lower > 0) {
		return true
	}
	// Mixed-case letters-only runs with valid raw base64 lengths are treated
	// as base64 even when the decoded payload is binary or non-printable.
	// Lengths that are invalid for raw base64 (len%4 == 1) and clearly
	// CamelCase word sequences remain accepted.
	switch len(run) % 4 {
	case 0, 2, 3:
		return !looksLikeCamelCaseWordSequence(run)
	default:
		return false
	}
}

func looksLikeCamelCaseWordSequence(run string) bool {
	if run == "" {
		return false
	}
	i := 0
	if run[i] >= 'a' && run[i] <= 'z' {
		for i < len(run) && run[i] >= 'a' && run[i] <= 'z' {
			i++
		}
		if i == len(run) {
			return false
		}
	}
	segments := 0
	longSegments := 0
	for i < len(run) {
		if run[i] < 'A' || run[i] > 'Z' {
			return false
		}
		start := i
		i++
		lowerCount := 0
		for i < len(run) && run[i] >= 'a' && run[i] <= 'z' {
			i++
			lowerCount++
		}
		if lowerCount == 0 {
			return false
		}
		segments++
		if i-start >= 3 {
			longSegments++
		}
	}
	// Require several multi-letter words so repeating binary payloads such as
	// ZgAaZgAa... do not qualify as prose.
	return segments >= 3 && longSegments >= 3
}

func (r *Redactor) hasLongHexBlob(text string) bool {
	minLen := r.cfg.LongHexMinLength
	for _, run := range strings.FieldsFunc(text, func(c rune) bool {
		return !((c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F'))
	}) {
		if len(run) >= minLen {
			return true
		}
	}
	return false
}

func decodeBase64Candidate(run string) (string, bool) {
	if len(run) < 8 {
		return "", false
	}
	var upper, lower, digit int
	for i := 0; i < len(run); i++ {
		c := run[i]
		switch {
		case c >= 'A' && c <= 'Z':
			upper++
		case c >= 'a' && c <= 'z':
			lower++
		case c >= '0' && c <= '9':
			digit++
		}
	}
	classes := 0
	if upper > 0 {
		classes++
	}
	if lower > 0 {
		classes++
	}
	if digit > 0 {
		classes++
	}
	if classes < 2 {
		return "", false
	}
	mapped := strings.NewReplacer("-", "+", "_", "/").Replace(strings.TrimRight(run, "="))
	data, err := base64.RawStdEncoding.DecodeString(mapped)
	if err != nil || len(data) == 0 {
		return "", false
	}
	if !utf8.Valid(data) {
		return "", false
	}
	printable := 0
	total := 0
	for _, r := range string(data) {
		total++
		if unicode.IsPrint(r) || unicode.IsSpace(r) {
			printable++
		}
	}
	if total == 0 || float64(printable)/float64(total) < 0.85 {
		return "", false
	}
	return string(data), true
}
