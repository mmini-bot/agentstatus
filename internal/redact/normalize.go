package redact

import (
	"sort"
	"strings"
	"unicode"
)

// Hangul syllable decomposition constants from the Unicode standard.
const (
	hangulSBase  = 0xAC00
	hangulLBase  = 0x1100
	hangulVBase  = 0x1161
	hangulTBase  = 0x11A7
	hangulLCount = 19
	hangulVCount = 21
	hangulTCount = 28
	hangulNCount = hangulVCount * hangulTCount
	hangulSCount = hangulLCount * hangulNCount
)

// NFKC applies Unicode compatibility decomposition followed by canonical
// composition using the generated Unicode 15.0 tables. It is the
// standard-library-only normalizer used by the redaction detectors.
func NFKC(s string) string {
	return string(composeRunes(canonicalOrder(decomposeRunes(s))))
}

func decomposeRunes(s string) []rune {
	out := make([]rune, 0, len(s))
	for _, r := range s {
		if r >= hangulSBase && r < hangulSBase+hangulSCount {
			idx := r - hangulSBase
			l := hangulLBase + idx/hangulNCount
			v := hangulVBase + (idx%hangulNCount)/hangulTCount
			t := hangulTBase + idx%hangulTCount
			out = append(out, l, v)
			if t != hangulTBase {
				out = append(out, t)
			}
			continue
		}
		if mapped, ok := nfkdMap[r]; ok {
			out = append(out, []rune(mapped)...)
			continue
		}
		out = append(out, r)
	}
	return out
}

func canonicalOrder(rs []rune) []rune {
	// Canonical ordering is stable within each combining sequence (a starter
	// followed by non-starters). Sorting each sequence separately avoids the
	// quadratic worst case of insertion sort on long adversarial runs of
	// combining marks.
	start := 0
	for start < len(rs) {
		end := start + 1
		for end < len(rs) && combiningClassOf(rs[end]) != 0 {
			end++
		}
		if end-start > 1 {
			seq := rs[start:end]
			sort.SliceStable(seq, func(i, j int) bool {
				return combiningClassOf(seq[i]) < combiningClassOf(seq[j])
			})
		}
		start = end
	}
	return rs
}

func combiningClassOf(r rune) uint8 {
	return combiningClass[r]
}

func composeRunes(rs []rune) []rune {
	if len(rs) == 0 {
		return rs
	}
	out := make([]rune, 0, len(rs))
	starter := -1
	var lastCC uint8
	for _, r := range rs {
		cc := combiningClassOf(r)
		if starter >= 0 && (lastCC == 0 || lastCC < cc) {
			if composed, ok := composePair(out[starter], r); ok {
				out[starter] = composed
				continue
			}
		}
		if cc == 0 {
			starter = len(out)
		}
		out = append(out, r)
		lastCC = cc
	}
	return out
}

func composePair(a, b rune) (rune, bool) {
	// Hangul L + V -> LV.
	if a >= hangulLBase && a < hangulLBase+hangulLCount &&
		b >= hangulVBase && b < hangulVBase+hangulVCount {
		lIdx := a - hangulLBase
		vIdx := b - hangulVBase
		return hangulSBase + (lIdx*hangulVCount+vIdx)*hangulTCount, true
	}
	// Hangul LV + T -> LVT.
	if a >= hangulSBase && a < hangulSBase+hangulSCount &&
		(a-hangulSBase)%hangulTCount == 0 &&
		b > hangulTBase && b < hangulTBase+hangulTCount {
		return a + (b - hangulTBase), true
	}
	composed, ok := composePairs[[2]rune{a, b}]
	return composed, ok
}

// stripInvisibles removes zero-width and other formatting characters that
// render as nothing and are commonly used to split up secret strings. It also
// removes variation selectors and combining grapheme joiners.
func stripInvisibles(s string) string {
	changed := false
	for _, r := range s {
		if isInvisible(r) {
			changed = true
			break
		}
	}
	if !changed {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for _, r := range s {
		if isInvisible(r) {
			continue
		}
		b.WriteRune(r)
	}
	return b.String()
}

func isInvisible(r rune) bool {
	if r == 0xFEFF || r == 0x00AD || r == 0x034F || r == 0x180E ||
		r == 0x115F || r == 0x1160 || r == 0x3164 || r == 0xFFA0 {
		return true
	}
	if r >= 0xFE00 && r <= 0xFE0F {
		return true
	}
	if r >= 0xE0100 && r <= 0xE01EF {
		return true
	}
	return unicode.Is(unicode.Cf, r)
}

// percentDecode decodes %HH escapes once. Invalid escapes are left untouched.
func percentDecode(s string) string {
	if !strings.ContainsRune(s, '%') {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] == '%' && i+2 < len(s) {
			hi, ok1 := hexVal(s[i+1])
			lo, ok2 := hexVal(s[i+2])
			if ok1 && ok2 {
				b.WriteByte(hi<<4 | lo)
				i += 2
				continue
			}
		}
		b.WriteByte(s[i])
	}
	return b.String()
}

func hexVal(c byte) (byte, bool) {
	switch {
	case c >= '0' && c <= '9':
		return c - '0', true
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10, true
	case c >= 'A' && c <= 'F':
		return c - 'A' + 10, true
	default:
		return 0, false
	}
}

// normalizeStages returns each representation produced while applying NFKC,
// zero-width removal, and up to three rounds of percent decoding. The first
// entry is the pre-decoding representation and the last entry is fully
// decoded. Scanning every stage prevents percent decoding from hiding an
// original form that itself matches a detector.
func normalizeStages(s string) []string {
	s = stripInvisibles(NFKC(s))
	stages := []string{s}
	for i := 0; i < 3; i++ {
		decoded := percentDecode(s)
		if decoded == s {
			break
		}
		s = stripInvisibles(NFKC(decoded))
		stages = append(stages, s)
	}
	return stages
}

func collapseSpace(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

func isLineBreak(r rune) bool {
	switch r {
	case '\n', '\r', '\v', '\f', '\u0085', '\u2028', '\u2029':
		return true
	default:
		return false
	}
}

// foldLinesPreserveSpaces removes line breaks without touching horizontal
// whitespace, preserving token boundaries such as the separator after
// "Bearer" while rejoining a token split across lines.
func foldLinesPreserveSpaces(s string) string {
	return strings.Map(func(r rune) rune {
		if isLineBreak(r) {
			return -1
		}
		return r
	}, s)
}

// foldLinesTrimEdges removes line breaks and trims horizontal whitespace at
// each line edge before concatenating the lines. This also rejoins tokens
// split across indented or trailing-space lines.
func foldLinesTrimEdges(s string) string {
	var b strings.Builder
	b.Grow(len(s))
	lineStart := 0
	flush := func(line string) {
		b.WriteString(strings.TrimSpace(line))
	}
	for i, r := range s {
		if isLineBreak(r) {
			flush(s[lineStart:i])
			lineStart = i + len(string(r))
		}
	}
	flush(s[lineStart:])
	return b.String()
}

// Normalize converts text into the canonical form scanned by all detectors:
// Unicode NFKC, removal of zero-width formatting characters, percent decoding
// (until stable, up to three rounds), and collapsing runs of whitespace to a
// single ASCII space with leading and trailing space trimmed.
func Normalize(s string) string {
	stages := normalizeStages(s)
	return collapseSpace(stages[len(stages)-1])
}
