package linkcodec

import (
	"slices"
	"strconv"
	"strings"
	"unicode/utf16"
	"unicode/utf8"
)

// JSON values are map[string]any, []any, string, int64, bool and nil. Signed documents use no floats, so the reader
// refuses fractions and exponents, and integers outside ±(2^53 − 1), which JCS could not write exactly. Duplicate
// keys, invalid UTF-8 and lone surrogates are refused too: a signed document has one reading.

// MaxSafeInt is 2^53 − 1, the largest integer JCS writes exactly.
const MaxSafeInt = 1<<53 - 1

// ParseJSON reads one strict JSON value.
func ParseJSON(data []byte) (any, error) {
	if !utf8.Valid(data) {
		return nil, Fail(CodeMalformed, "invalid UTF-8")
	}
	p := &parser{s: string(data)}
	p.space()
	v, err := p.value(0)
	if err != nil {
		return nil, err
	}
	p.space()
	if p.i != len(p.s) {
		return nil, Fail(CodeMalformed, "trailing data")
	}
	return v, nil
}

// ParseObject reads one strict JSON object.
func ParseObject(data []byte) (map[string]any, error) {
	v, err := ParseJSON(data)
	if err != nil {
		return nil, err
	}
	m, ok := v.(map[string]any)
	if !ok {
		return nil, Fail(CodeMalformed, "not an object")
	}
	return m, nil
}

const maxDepth = 32

type parser struct {
	s string
	i int
}

func (p *parser) fail(what string) error { return Fail(CodeMalformed, "%s at %d", what, p.i) }

func (p *parser) space() {
	for p.i < len(p.s) && strings.IndexByte(" \t\r\n", p.s[p.i]) >= 0 {
		p.i++
	}
}

func (p *parser) literal(word string, v any) (any, error) {
	if !strings.HasPrefix(p.s[p.i:], word) {
		return nil, p.fail("bad literal")
	}
	p.i += len(word)
	return v, nil
}

func (p *parser) value(depth int) (any, error) {
	if depth > maxDepth {
		return nil, p.fail("too deep")
	}
	if p.i >= len(p.s) {
		return nil, p.fail("unexpected end")
	}
	switch c := p.s[p.i]; {
	case c == '{':
		return p.object(depth)
	case c == '[':
		return p.array(depth)
	case c == '"':
		return p.str()
	case c == 't':
		return p.literal("true", true)
	case c == 'f':
		return p.literal("false", false)
	case c == 'n':
		return p.literal("null", nil)
	case c == '-' || (c >= '0' && c <= '9'):
		return p.number()
	default:
		return nil, p.fail("unexpected character")
	}
}

func (p *parser) object(depth int) (any, error) {
	p.i++
	m := map[string]any{}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == '}' {
		p.i++
		return m, nil
	}
	for {
		p.space()
		if p.i >= len(p.s) || p.s[p.i] != '"' {
			return nil, p.fail("expected key")
		}
		k, err := p.str()
		if err != nil {
			return nil, err
		}
		if _, dup := m[k]; dup {
			return nil, p.fail("duplicate key")
		}
		p.space()
		if p.i >= len(p.s) || p.s[p.i] != ':' {
			return nil, p.fail("expected ':'")
		}
		p.i++
		p.space()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		m[k] = v
		p.space()
		if p.i >= len(p.s) {
			return nil, p.fail("unexpected end")
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == '}' {
			p.i++
			return m, nil
		}
		return nil, p.fail("expected ',' or '}'")
	}
}

func (p *parser) array(depth int) (any, error) {
	p.i++
	a := []any{}
	p.space()
	if p.i < len(p.s) && p.s[p.i] == ']' {
		p.i++
		return a, nil
	}
	for {
		p.space()
		v, err := p.value(depth + 1)
		if err != nil {
			return nil, err
		}
		a = append(a, v)
		p.space()
		if p.i >= len(p.s) {
			return nil, p.fail("unexpected end")
		}
		if p.s[p.i] == ',' {
			p.i++
			continue
		}
		if p.s[p.i] == ']' {
			p.i++
			return a, nil
		}
		return nil, p.fail("expected ',' or ']'")
	}
}

func (p *parser) number() (any, error) {
	start := p.i
	if p.s[p.i] == '-' {
		p.i++
	}
	digits := p.i
	for p.i < len(p.s) && p.s[p.i] >= '0' && p.s[p.i] <= '9' {
		p.i++
	}
	n := p.i - digits
	if n == 0 || (n > 1 && p.s[digits] == '0') {
		return nil, p.fail("bad number")
	}
	if p.i < len(p.s) && strings.IndexByte(".eE", p.s[p.i]) >= 0 {
		return nil, p.fail("not an integer")
	}
	text := p.s[start:p.i]
	if text == "-0" {
		return nil, p.fail("negative zero")
	}
	v, err := strconv.ParseInt(text, 10, 64)
	if err != nil || v > MaxSafeInt || v < -MaxSafeInt {
		return nil, p.fail("integer out of range")
	}
	return v, nil
}

func hex4(s string) (rune, bool) {
	v, err := strconv.ParseUint(s, 16, 16)
	return rune(v), err == nil && len(s) == 4
}

func (p *parser) str() (string, error) {
	p.i++
	var b strings.Builder
	for {
		if p.i >= len(p.s) {
			return "", p.fail("unterminated string")
		}
		c := p.s[p.i]
		switch {
		case c == '"':
			p.i++
			return b.String(), nil
		case c < 0x20:
			return "", p.fail("control character in string")
		case c != '\\':
			b.WriteByte(c)
			p.i++
			continue
		}
		p.i++
		if p.i >= len(p.s) {
			return "", p.fail("bad escape")
		}
		e := p.s[p.i]
		p.i++
		switch e {
		case '"', '\\', '/':
			b.WriteByte(e)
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
			if p.i+4 > len(p.s) {
				return "", p.fail("bad escape")
			}
			r, ok := hex4(p.s[p.i : p.i+4])
			if !ok {
				return "", p.fail("bad escape")
			}
			p.i += 4
			if utf16.IsSurrogate(r) {
				if r >= 0xdc00 || p.i+6 > len(p.s) || p.s[p.i:p.i+2] != `\u` {
					return "", p.fail("lone surrogate")
				}
				lo, ok := hex4(p.s[p.i+2 : p.i+6])
				if !ok || lo < 0xdc00 || lo > 0xdfff {
					return "", p.fail("lone surrogate")
				}
				p.i += 6
				r = utf16.DecodeRune(r, lo)
			}
			b.WriteRune(r)
		default:
			return "", p.fail("bad escape")
		}
	}
}

// JCS writes v as RFC 8785 canonical JSON: keys sorted by UTF-16 code units, no whitespace, minimal escapes.
// It panics on a value outside the JSON model; protocol code builds only model values.
func JCS(v any) []byte {
	var b strings.Builder
	writeJCS(&b, v)
	return []byte(b.String())
}

func utf16Less(a, b string) int {
	return slices.Compare(utf16.Encode([]rune(a)), utf16.Encode([]rune(b)))
}

func writeJCS(b *strings.Builder, v any) {
	switch t := v.(type) {
	case nil:
		b.WriteString("null")
	case bool:
		b.WriteString(strconv.FormatBool(t))
	case int:
		writeJCS(b, int64(t))
	case int64:
		if t > MaxSafeInt || t < -MaxSafeInt {
			panic("linkcodec: integer out of JCS range")
		}
		b.WriteString(strconv.FormatInt(t, 10))
	case string:
		writeString(b, t)
	case []any:
		b.WriteByte('[')
		for i, e := range t {
			if i > 0 {
				b.WriteByte(',')
			}
			writeJCS(b, e)
		}
		b.WriteByte(']')
	case []string:
		a := make([]any, len(t))
		for i, s := range t {
			a[i] = s
		}
		writeJCS(b, a)
	case map[string]any:
		keys := make([]string, 0, len(t))
		for k := range t {
			keys = append(keys, k)
		}
		slices.SortFunc(keys, utf16Less)
		b.WriteByte('{')
		for i, k := range keys {
			if i > 0 {
				b.WriteByte(',')
			}
			writeString(b, k)
			b.WriteByte(':')
			writeJCS(b, t[k])
		}
		b.WriteByte('}')
	default:
		panic("linkcodec: value outside the JSON model")
	}
}

func writeString(b *strings.Builder, s string) {
	b.WriteByte('"')
	for _, r := range s {
		switch r {
		case '"':
			b.WriteString(`\"`)
		case '\\':
			b.WriteString(`\\`)
		case '\b':
			b.WriteString(`\b`)
		case '\f':
			b.WriteString(`\f`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		case '\t':
			b.WriteString(`\t`)
		default:
			if r < 0x20 {
				b.WriteString(`\u00`)
				b.WriteByte("0123456789abcdef"[r>>4])
				b.WriteByte("0123456789abcdef"[r&0xf])
			} else {
				b.WriteRune(r)
			}
		}
	}
	b.WriteByte('"')
}

// Field readers for decoded objects. Each fails with "malformed" when the field is missing or has another type.

// Str reads a string field.
func Str(m map[string]any, k string) (string, error) {
	v, ok := m[k].(string)
	if !ok {
		return "", Fail(CodeMalformed, "field %q: want a string", k)
	}
	return v, nil
}

// Int reads an integer field.
func Int(m map[string]any, k string) (int64, error) {
	v, ok := m[k].(int64)
	if !ok {
		return 0, Fail(CodeMalformed, "field %q: want an integer", k)
	}
	return v, nil
}

// Obj reads an object field.
func Obj(m map[string]any, k string) (map[string]any, error) {
	v, ok := m[k].(map[string]any)
	if !ok {
		return nil, Fail(CodeMalformed, "field %q: want an object", k)
	}
	return v, nil
}

// Arr reads an array field.
func Arr(m map[string]any, k string) ([]any, error) {
	v, ok := m[k].([]any)
	if !ok {
		return nil, Fail(CodeMalformed, "field %q: want an array", k)
	}
	return v, nil
}

// Bin reads a base64url field of exactly n bytes (n < 0: any length).
func Bin(m map[string]any, k string, n int) ([]byte, error) {
	s, err := Str(m, k)
	if err != nil {
		return nil, err
	}
	if n < 0 {
		return FromB64(s)
	}
	return FromB64Len(s, n)
}

// ID reads a 26-character ID field and returns its 16 bytes.
func ID(m map[string]any, k string) ([]byte, error) {
	s, err := Str(m, k)
	if err != nil {
		return nil, err
	}
	return DecodeID(s)
}

// Without returns a shallow copy of m without the named keys.
func Without(m map[string]any, keys ...string) map[string]any {
	out := make(map[string]any, len(m))
	for k, v := range m {
		if !slices.Contains(keys, k) {
			out[k] = v
		}
	}
	return out
}
