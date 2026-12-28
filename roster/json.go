package roster

import (
	"bytes"
	"sort"
	"strconv"
	"strings"
	"unicode/utf8"
)

// maxJSONDepth bounds recursion so hostile input cannot exhaust the stack.
const maxJSONDepth = 64

type jKind int

const (
	jNull jKind = iota
	jBool
	jNumber
	jString
	jArray
	jObject
)

type jMember struct {
	Key string
	Val *jValue
}

type jValue struct {
	kind jKind
	b    bool
	num  int64
	str  string
	arr  []*jValue
	obj  []jMember
}

type jsonMode struct {
	allowWhitespace bool
	strictCanonical bool // strict roster/anchor mode: no whitespace, no escapes, canonical numbers/strings
	allowUnicode    bool // draft mode may contain decoded unicode until schema checks
}

var rosterJSONMode = jsonMode{allowWhitespace: false, strictCanonical: true}
var draftJSONMode = jsonMode{allowWhitespace: true, strictCanonical: false}

// parseStrictJSON parses data according to mode. Roster documents use
// rosterJSONMode, which refuses whitespace outside strings with noncanonical
// and refuses duplicate members at any depth with duplicate_member.
func parseStrictJSON(data []byte, mode jsonMode) (*jValue, error) {
	if len(data) == 0 {
		return nil, NewError(CodeParseError, "empty JSON document")
	}
	if bytes.HasPrefix(data, []byte{0xef, 0xbb, 0xbf}) {
		return nil, NewError(CodeParseError, "UTF-8 byte order mark is not allowed")
	}
	if !utf8.Valid(data) {
		return nil, NewError(CodeParseError, "document is not valid UTF-8")
	}
	if !mode.allowWhitespace && hasWhitespaceOutsideStrings(data) {
		return nil, NewError(CodeNoncanonical, "whitespace outside strings")
	}
	p := &jsonParser{data: data, mode: mode}
	if mode.allowWhitespace {
		p.skipWhitespace()
	}
	v, err := p.parseValue(0)
	if err != nil {
		return nil, err
	}
	if mode.allowWhitespace {
		p.skipWhitespace()
	}
	if p.i != len(p.data) {
		if !mode.allowWhitespace && isJSONWhitespace(p.data[p.i]) {
			return nil, NewError(CodeNoncanonical, "whitespace outside strings")
		}
		return nil, NewError(CodeParseError, "trailing data after JSON value")
	}
	return v, nil
}

func hasWhitespaceOutsideStrings(data []byte) bool {
	inString := false
	for i := 0; i < len(data); i++ {
		c := data[i]
		if inString {
			if c == '\\' {
				i++
				continue
			}
			if c == '"' {
				inString = false
			}
			continue
		}
		if c == '"' {
			inString = true
			continue
		}
		if isJSONWhitespace(c) {
			return true
		}
	}
	return false
}

type jsonParser struct {
	data []byte
	i    int
	mode jsonMode
}

func isJSONWhitespace(c byte) bool {
	return c == ' ' || c == '\t' || c == '\r' || c == '\n'
}

func (p *jsonParser) skipWhitespace() {
	for p.i < len(p.data) && isJSONWhitespace(p.data[p.i]) {
		p.i++
	}
}

func (p *jsonParser) parseValue(depth int) (*jValue, error) {
	if depth > maxJSONDepth {
		return nil, NewError(CodeParseError, "JSON nesting is too deep")
	}
	if p.i >= len(p.data) {
		return nil, NewError(CodeParseError, "unexpected end of JSON")
	}
	c := p.data[p.i]
	if isJSONWhitespace(c) {
		if !p.mode.allowWhitespace {
			return nil, NewError(CodeNoncanonical, "whitespace outside strings")
		}
		p.skipWhitespace()
		if p.i >= len(p.data) {
			return nil, NewError(CodeParseError, "unexpected end of JSON")
		}
		c = p.data[p.i]
	}
	switch c {
	case '{':
		return p.parseObject(depth + 1)
	case '[':
		return p.parseArray(depth + 1)
	case '"':
		s, err := p.parseString()
		if err != nil {
			return nil, err
		}
		return &jValue{kind: jString, str: s}, nil
	case 't':
		if bytes.HasPrefix(p.data[p.i:], []byte("true")) {
			p.i += 4
			return &jValue{kind: jBool, b: true}, nil
		}
		return nil, NewError(CodeParseError, "invalid literal")
	case 'f':
		if bytes.HasPrefix(p.data[p.i:], []byte("false")) {
			p.i += 5
			return &jValue{kind: jBool, b: false}, nil
		}
		return nil, NewError(CodeParseError, "invalid literal")
	case 'n':
		if bytes.HasPrefix(p.data[p.i:], []byte("null")) {
			p.i += 4
			return &jValue{kind: jNull}, nil
		}
		return nil, NewError(CodeParseError, "invalid literal")
	case '-', '0', '1', '2', '3', '4', '5', '6', '7', '8', '9':
		return p.parseNumber()
	default:
		return nil, NewError(CodeParseError, "unexpected character in JSON")
	}
}

func (p *jsonParser) parseObject(depth int) (*jValue, error) {
	p.i++ // '{'
	obj := &jValue{kind: jObject}
	seen := make(map[string]struct{})
	first := true
	for {
		if p.mode.allowWhitespace {
			p.skipWhitespace()
		}
		if p.i >= len(p.data) {
			return nil, NewError(CodeParseError, "unterminated object")
		}
		if p.data[p.i] == '}' {
			p.i++
			return obj, nil
		}
		if !first {
			if p.data[p.i] != ',' {
				return nil, NewError(CodeParseError, "expected comma in object")
			}
			p.i++
			if p.mode.allowWhitespace {
				p.skipWhitespace()
			}
			if p.i >= len(p.data) {
				return nil, NewError(CodeParseError, "unterminated object")
			}
			if p.data[p.i] == '}' {
				return nil, NewError(CodeParseError, "trailing comma in object")
			}
		}
		first = false
		if p.data[p.i] != '"' {
			return nil, NewError(CodeParseError, "object member name must be a string")
		}
		key, err := p.parseString()
		if err != nil {
			return nil, err
		}
		if _, dup := seen[key]; dup {
			return nil, NewError(CodeDuplicateMember, "duplicate member "+key)
		}
		seen[key] = struct{}{}
		if p.mode.allowWhitespace {
			p.skipWhitespace()
		}
		if p.i >= len(p.data) || p.data[p.i] != ':' {
			return nil, NewError(CodeParseError, "expected colon after member name")
		}
		p.i++
		if p.mode.allowWhitespace {
			p.skipWhitespace()
		}
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		obj.obj = append(obj.obj, jMember{Key: key, Val: val})
	}
}

func (p *jsonParser) parseArray(depth int) (*jValue, error) {
	p.i++ // '['
	arr := &jValue{kind: jArray}
	first := true
	for {
		if p.mode.allowWhitespace {
			p.skipWhitespace()
		}
		if p.i >= len(p.data) {
			return nil, NewError(CodeParseError, "unterminated array")
		}
		if p.data[p.i] == ']' {
			p.i++
			return arr, nil
		}
		if !first {
			if p.data[p.i] != ',' {
				return nil, NewError(CodeParseError, "expected comma in array")
			}
			p.i++
			if p.mode.allowWhitespace {
				p.skipWhitespace()
			}
			if p.i >= len(p.data) {
				return nil, NewError(CodeParseError, "unterminated array")
			}
			if p.data[p.i] == ']' {
				return nil, NewError(CodeParseError, "trailing comma in array")
			}
		}
		first = false
		val, err := p.parseValue(depth)
		if err != nil {
			return nil, err
		}
		arr.arr = append(arr.arr, val)
	}
}

func (p *jsonParser) parseString() (string, error) {
	p.i++ // opening quote
	var b strings.Builder
	hadEscape := false
	hadNonASCII := false
	for {
		if p.i >= len(p.data) {
			return "", NewError(CodeParseError, "unterminated string")
		}
		c := p.data[p.i]
		if c == '"' {
			p.i++
			if p.mode.strictCanonical && hadEscape {
				return "", NewError(CodeNoncanonical, "escape sequence in string")
			}
			if p.mode.strictCanonical && hadNonASCII {
				return "", NewError(CodeNoncanonical, "non-ASCII byte in string")
			}
			if p.mode.strictCanonical {
				for i := 0; i < len(b.String()); i++ {
					ch := b.String()[i]
					if ch < 0x20 || ch > 0x7e || ch == '"' || ch == '\\' {
						return "", NewError(CodeNoncanonical, "string byte outside printable ASCII")
					}
				}
			}
			return b.String(), nil
		}
		if c == '\\' {
			hadEscape = true
			p.i++
			if p.i >= len(p.data) {
				return "", NewError(CodeParseError, "unterminated escape sequence")
			}
			esc := p.data[p.i]
			p.i++
			switch esc {
			case '"', '\\', '/':
				b.WriteByte(esc)
			case 'b':
				b.WriteByte('\b')
			case 'f':
				b.WriteByte('\f')
			case 'n':
				b.WriteByte('\n')
			case 'r':
				b.WriteByte('\r')
			case 't':
				b.WriteByte('\t')
			case 'u':
				if p.i+4 > len(p.data) {
					return "", NewError(CodeParseError, "short unicode escape")
				}
				hexPart := string(p.data[p.i : p.i+4])
				n, err := strconv.ParseUint(hexPart, 16, 16)
				if err != nil {
					return "", NewError(CodeParseError, "invalid unicode escape")
				}
				p.i += 4
				r := rune(n)
				// Surrogate pairs are decoded for completeness.
				if r >= 0xd800 && r <= 0xdbff {
					if p.i+6 <= len(p.data) && p.data[p.i] == '\\' && p.data[p.i+1] == 'u' {
						lo, err := strconv.ParseUint(string(p.data[p.i+2:p.i+6]), 16, 16)
						if err == nil && lo >= 0xdc00 && lo <= 0xdfff {
							p.i += 6
							r = 0x10000 + (r-0xd800)<<10 + (rune(lo) - 0xdc00)
						}
					}
				}
				var runeBuf [utf8.UTFMax]byte
				nw := utf8.EncodeRune(runeBuf[:], r)
				b.Write(runeBuf[:nw])
				if r < 0x80 {
					// Still mark non-ASCII handling through the escape flag.
				} else {
					hadNonASCII = true
				}
			default:
				return "", NewError(CodeParseError, "invalid escape sequence")
			}
			continue
		}
		if c < 0x20 {
			return "", NewError(CodeParseError, "unescaped control character in string")
		}
		if c < 0x80 {
			b.WriteByte(c)
			p.i++
			continue
		}
		r, size := utf8.DecodeRune(p.data[p.i:])
		if r == utf8.RuneError && size == 1 {
			return "", NewError(CodeParseError, "invalid UTF-8 in string")
		}
		hadNonASCII = true
		b.Write(p.data[p.i : p.i+size])
		p.i += size
	}
}

func (p *jsonParser) parseNumber() (*jValue, error) {
	start := p.i
	if p.data[p.i] == '-' {
		p.i++
		if p.i >= len(p.data) || p.data[p.i] < '0' || p.data[p.i] > '9' {
			return nil, NewError(CodeParseError, "invalid number")
		}
	}
	leadingZero := false
	if p.i < len(p.data) && p.data[p.i] == '0' {
		p.i++
		if p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			leadingZero = true
			for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
				p.i++
			}
		}
	} else {
		if p.i >= len(p.data) || p.data[p.i] < '1' || p.data[p.i] > '9' {
			return nil, NewError(CodeParseError, "invalid number")
		}
		for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			p.i++
		}
	}
	hadFraction := false
	hadExponent := false
	if p.i < len(p.data) && p.data[p.i] == '.' {
		hadFraction = true
		p.i++
		if p.i >= len(p.data) || p.data[p.i] < '0' || p.data[p.i] > '9' {
			return nil, NewError(CodeParseError, "invalid number fraction")
		}
		for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			p.i++
		}
	}
	if p.i < len(p.data) && (p.data[p.i] == 'e' || p.data[p.i] == 'E') {
		hadExponent = true
		p.i++
		if p.i < len(p.data) && (p.data[p.i] == '+' || p.data[p.i] == '-') {
			p.i++
		}
		if p.i >= len(p.data) || p.data[p.i] < '0' || p.data[p.i] > '9' {
			return nil, NewError(CodeParseError, "invalid number exponent")
		}
		for p.i < len(p.data) && p.data[p.i] >= '0' && p.data[p.i] <= '9' {
			p.i++
		}
	}
	token := string(p.data[start:p.i])
	if p.mode.strictCanonical {
		if token[0] == '-' || leadingZero || hadFraction || hadExponent {
			return nil, NewError(CodeNoncanonical, "number is not a canonical non-negative integer")
		}
		n, err := strconv.ParseUint(token, 10, 64)
		if err != nil || n > uint64(MaxSequence) {
			return nil, NewError(CodeNoncanonical, "number cannot round-trip exactly as an IEEE 754 double")
		}
		return &jValue{kind: jNumber, num: int64(n)}, nil
	}
	// Draft files still normalize to integer sequence numbers later; reject
	// non-canonical numbers here with noncanonical as well.
	if token[0] == '-' || leadingZero || hadFraction || hadExponent {
		return nil, NewError(CodeNoncanonical, "number is not a canonical non-negative integer")
	}
	n, err := strconv.ParseUint(token, 10, 64)
	if err != nil || n > uint64(MaxSequence) {
		return nil, NewError(CodeNoncanonical, "number cannot round-trip exactly as an IEEE 754 double")
	}
	return &jValue{kind: jNumber, num: int64(n)}, nil
}

// canonicalJSON encodes a parsed generic value using the JCS rules for the
// restricted value space of this specification. Object members are sorted by
// member name in ascending UTF-16 code unit order; every name is ASCII, so
// sorting by byte order is identical. Array order is preserved.
func (v *jValue) canonicalJSON() ([]byte, error) {
	var buf bytes.Buffer
	if err := writeCanonicalValue(&buf, v); err != nil {
		return nil, err
	}
	return buf.Bytes(), nil
}

func writeCanonicalValue(buf *bytes.Buffer, v *jValue) error {
	if v == nil {
		return NewError(CodeParseError, "nil JSON value")
	}
	switch v.kind {
	case jNull:
		buf.WriteString("null")
	case jBool:
		if v.b {
			buf.WriteString("true")
		} else {
			buf.WriteString("false")
		}
	case jNumber:
		buf.WriteString(strconv.FormatInt(v.num, 10))
	case jString:
		writeCanonicalString(buf, v.str)
	case jArray:
		buf.WriteByte('[')
		for i, el := range v.arr {
			if i > 0 {
				buf.WriteByte(',')
			}
			if err := writeCanonicalValue(buf, el); err != nil {
				return err
			}
		}
		buf.WriteByte(']')
	case jObject:
		members := append([]jMember(nil), v.obj...)
		sort.Slice(members, func(i, j int) bool {
			return utf16Less(members[i].Key, members[j].Key)
		})
		buf.WriteByte('{')
		for i, m := range members {
			if i > 0 {
				buf.WriteByte(',')
			}
			writeCanonicalString(buf, m.Key)
			buf.WriteByte(':')
			if err := writeCanonicalValue(buf, m.Val); err != nil {
				return err
			}
		}
		buf.WriteByte('}')
	default:
		return NewError(CodeParseError, "unknown JSON value kind")
	}
	return nil
}

func utf16Less(a, b string) bool {
	// All version-1 names are ASCII, but comparing by UTF-16 code units keeps
	// the encoder faithful if it is ever used on generic values.
	ar := []rune(a)
	br := []rune(b)
	for i := 0; i < len(ar) && i < len(br); i++ {
		au := utf16Units(ar[i])
		bu := utf16Units(br[i])
		for j := 0; j < len(au) && j < len(bu); j++ {
			if au[j] != bu[j] {
				return au[j] < bu[j]
			}
		}
		if len(au) != len(bu) {
			return len(au) < len(bu)
		}
	}
	return len(ar) < len(br)
}

func utf16Units(r rune) []uint16 {
	if r <= 0xffff {
		return []uint16{uint16(r)}
	}
	r -= 0x10000
	return []uint16{uint16(0xd800 + (r >> 10)), uint16(0xdc00 + (r & 0x3ff))}
}

func writeCanonicalString(buf *bytes.Buffer, s string) {
	// The specification permits only printable ASCII without quote or
	// backslash, so no escapes are needed in valid documents. Invalid strings
	// are rejected by schema validation before encoding; escaping here keeps
	// the generic encoder total for draft values.
	buf.WriteByte('"')
	for i := 0; i < len(s); i++ {
		c := s[i]
		switch c {
		case '"', '\\':
			buf.WriteByte('\\')
			buf.WriteByte(c)
		case '\b':
			buf.WriteString(`\b`)
		case '\f':
			buf.WriteString(`\f`)
		case '\n':
			buf.WriteString(`\n`)
		case '\r':
			buf.WriteString(`\r`)
		case '\t':
			buf.WriteString(`\t`)
		default:
			if c < 0x20 {
				buf.WriteString(`\u00`)
				const hexDigits = "0123456789abcdef"
				buf.WriteByte(hexDigits[c>>4])
				buf.WriteByte(hexDigits[c&0xf])
			} else {
				buf.WriteByte(c)
			}
		}
	}
	buf.WriteByte('"')
}

func (v *jValue) memberMap() (map[string]*jValue, error) {
	if v == nil || v.kind != jObject {
		return nil, NewError(CodeSchema, "expected JSON object")
	}
	m := make(map[string]*jValue, len(v.obj))
	for _, mem := range v.obj {
		m[mem.Key] = mem.Val
	}
	return m, nil
}

func (v *jValue) asString(field string) (string, error) {
	if v == nil || v.kind != jString {
		return "", NewError(CodeSchema, field+" must be a string")
	}
	return v.str, nil
}

func (v *jValue) asNumber(field string) (int64, error) {
	if v == nil || v.kind != jNumber {
		return 0, NewError(CodeSchema, field+" must be an integer")
	}
	return v.num, nil
}

func (v *jValue) asArray(field string) ([]*jValue, error) {
	if v == nil || v.kind != jArray {
		return nil, NewError(CodeSchema, field+" must be an array")
	}
	return v.arr, nil
}

func checkMembers(obj map[string]*jValue, allowed []string, required []string, where string) error {
	allow := make(map[string]struct{}, len(allowed))
	for _, a := range allowed {
		allow[a] = struct{}{}
	}
	for k := range obj {
		if _, ok := allow[k]; !ok {
			return NewError(CodeUnknownMember, "unknown member "+where+"."+k)
		}
	}
	for _, r := range required {
		if _, ok := obj[r]; !ok {
			return NewError(CodeSchema, "missing required member "+where+"."+r)
		}
	}
	return nil
}
