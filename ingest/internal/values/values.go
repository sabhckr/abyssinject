// Package values mirrors abyssinject.passive.values rule for rule.
package values

import (
	"bytes"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"unicode/utf8"
)

const (
	MaxNameChars   = 256
	VeryLongChars  = 256
	MaxStrictDepth = 512
)

// Lossy decodes UTF-8 replacing every invalid byte with U+FFFD.
func Lossy(b []byte) string {
	if utf8.Valid(b) {
		return string(b)
	}
	var sb strings.Builder
	for i := 0; i < len(b); {
		r, size := utf8.DecodeRune(b[i:])
		if r == utf8.RuneError && size <= 1 {
			sb.WriteRune(utf8.RuneError)
			i++
			continue
		}
		sb.WriteRune(r)
		i += size
	}
	return sb.String()
}

func isHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f') || (c >= 'A' && c <= 'F')
}

func unhex(c byte) byte {
	switch {
	case c >= '0' && c <= '9':
		return c - '0'
	case c >= 'a' && c <= 'f':
		return c - 'a' + 10
	default:
		return c - 'A' + 10
	}
}

func PercentDecode(text string, plus bool) string {
	if plus {
		text = strings.ReplaceAll(text, "+", " ")
	}
	raw := []byte(text)
	if bytes.IndexByte(raw, '%') < 0 {
		return Lossy(raw)
	}
	out := make([]byte, 0, len(raw))
	for i := 0; i < len(raw); {
		if raw[i] == '%' && i+2 < len(raw) && isHex(raw[i+1]) && isHex(raw[i+2]) {
			out = append(out, unhex(raw[i+1])<<4|unhex(raw[i+2]))
			i += 3
			continue
		}
		out = append(out, raw[i])
		i++
	}
	return Lossy(out)
}

type Pair struct{ Name, Value string }

func ParseURLEncoded(text string) []Pair {
	var out []Pair
	for _, piece := range strings.Split(text, "&") {
		if piece == "" {
			continue
		}
		name, value, _ := strings.Cut(piece, "=")
		out = append(out, Pair{name, value})
	}
	return out
}

func ClipName(name string) string {
	n := 0
	for i := range name {
		if n == MaxNameChars {
			return name[:i]
		}
		n++
	}
	return name
}

func full(p string) *regexp.Regexp { return regexp.MustCompile("^(?:" + p + ")$") }

var (
	reInteger  = full(`-?[0-9]+`)
	reDecimal  = full(`-?[0-9]+\.[0-9]+`)
	reUUID     = full(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	reDate     = full(`[0-9]{4}-[0-9]{2}-[0-9]{2}`)
	reDatetime = full(`[0-9]{4}-[0-9]{2}-[0-9]{2}[T ][0-9]{2}:[0-9]{2}(?::[0-9]{2}(?:\.[0-9]{1,9})?)?(?:Z|[+-][0-9]{2}:?[0-9]{2})?`)
	reEmail    = full(`[^@ \t\r\n]{1,64}@[^@ \t\r\n]{1,255}\.[A-Za-z]{2,24}`)
	reURL      = full(`(?i)https?://[^ \t\r\n]+`)
	reHex      = full(`[0-9a-fA-F]{8,}`)
	reBase64   = full(`[A-Za-z0-9+/]+={0,2}`)
	rePath     = full(`/[^ \t\r\n]*`)
	reAlpha    = full(`[A-Za-z]+`)
	reAlnum    = full(`[A-Za-z0-9_.-]+`)
	reLitInt   = full(`-?[0-9]+`)

	reDoublePct = regexp.MustCompile(`%25[0-9A-Fa-f]{2}`)
	rePct       = regexp.MustCompile(`%[0-9A-Fa-f]{2}`)
	reEntity    = regexp.MustCompile(`&(?:#[0-9]{1,7}|#[xX][0-9A-Fa-f]{1,6}|[A-Za-z][A-Za-z0-9]{1,31});`)
	reUniEsc    = regexp.MustCompile(`\\u[0-9A-Fa-f]{4}`)
	reLeadZero  = full(`0[0-9]+`)
	reNegative  = full(`-[0-9]+(?:\.[0-9]+)?`)
)

// NestingDepth is the maximum bracket nesting outside strings.
func NestingDepth(text string) int {
	depth, deepest := 0, 0
	inString, escaped := false, false
	for i := 0; i < len(text); i++ {
		ch := text[i]
		if inString {
			if escaped {
				escaped = false
			} else if ch == '\\' {
				escaped = true
			} else if ch == '"' {
				inString = false
			}
			continue
		}
		switch ch {
		case '"':
			inString = true
		case '{', '[':
			depth++
			if depth > deepest {
				deepest = depth
			}
		case '}', ']':
			if depth > 0 {
				depth--
			}
		}
	}
	return deepest
}

func IsStrictJSON(text string) bool {
	if NestingDepth(text) > MaxStrictDepth {
		return false
	}
	_, err := ParseOrdered(text)
	return err == nil
}

func hasControl(s string) bool {
	for _, c := range s {
		if (c < 32 && c != '\t' && c != '\r' && c != '\n') || c == 127 {
			return true
		}
	}
	return false
}

func Categorize(v string) string {
	if v == "" {
		return "empty"
	}
	if l := strings.ToLower(v); l == "true" || l == "false" {
		return "boolean"
	}
	switch {
	case reInteger.MatchString(v):
		return "integer"
	case reDecimal.MatchString(v):
		return "decimal"
	case reUUID.MatchString(v):
		return "uuid"
	case reDate.MatchString(v):
		return "date"
	case reDatetime.MatchString(v):
		return "datetime"
	case reEmail.MatchString(v):
		return "email"
	case reURL.MatchString(v):
		return "url"
	}
	if (v[0] == '{' || v[0] == '[') && IsStrictJSON(v) {
		return "json"
	}
	n := utf8.RuneCountInString(v)
	if reHex.MatchString(v) && n%2 == 0 {
		return "hex"
	}
	if n >= 16 && n%4 == 0 && reBase64.MatchString(v) && strings.ContainsAny(v, "+/=") {
		return "base64"
	}
	switch {
	case rePath.MatchString(v):
		return "path"
	case reAlpha.MatchString(v):
		return "alpha"
	case reAlnum.MatchString(v):
		return "alphanumeric"
	}
	if hasControl(v) || strings.Contains(v, "\x00") || strings.ContainsRune(v, utf8.RuneError) {
		return "binary"
	}
	return "text"
}

func CategorizeJSONLiteral(lit string) string {
	switch {
	case lit == "null":
		return "null"
	case lit == "true" || lit == "false":
		return "boolean"
	case reLitInt.MatchString(lit):
		return "integer"
	}
	return "decimal"
}

func DetectEncoding(raw, decoded string) string {
	switch {
	case reDoublePct.MatchString(raw):
		return "double_url"
	case rePct.MatchString(raw):
		return "url"
	case reEntity.MatchString(decoded):
		return "html_entity"
	case reUniEsc.MatchString(decoded):
		return "unicode_escape"
	}
	return "none"
}

func Traits(v string) []string {
	nonASCII, control := false, false
	for _, c := range v {
		if c > 127 {
			nonASCII = true
		}
		if (c < 32 && c != '\t' && c != '\r' && c != '\n' && c != 0) || c == 127 {
			control = true
		}
	}
	checks := []struct {
		name string
		ok   bool
	}{
		{"single_quote", strings.Contains(v, "'")},
		{"double_quote", strings.Contains(v, `"`)},
		{"backslash", strings.Contains(v, `\`)},
		{"semicolon", strings.Contains(v, ";")},
		{"sql_comment_sequence", strings.Contains(v, "--") || strings.Contains(v, "/*") || strings.Contains(v, "*/")},
		{"parenthesis", strings.ContainsAny(v, "()")},
		{"whitespace", strings.ContainsAny(v, " \t\r\n")},
		{"non_ascii", nonASCII},
		{"control_character", control},
		{"null_byte", strings.Contains(v, "\x00")},
		{"leading_zero", reLeadZero.MatchString(v)},
		{"negative_number", reNegative.MatchString(v)},
		{"very_long", utf8.RuneCountInString(v) > VeryLongChars},
	}
	out := []string{}
	for _, c := range checks {
		if c.ok {
			out = append(out, c.name)
		}
	}
	return out
}

// Node is an ordered JSON tree (duplicate keys and number literals preserved).
type Node struct {
	Kind     string // object, array, string, number, boolean, null
	Text     string // string value or literal text
	Keys     []string
	Children []*Node
}

func ParseOrdered(text string) (*Node, error) {
	dec := json.NewDecoder(strings.NewReader(text))
	dec.UseNumber()
	root, err := parseValue(dec)
	if err != nil {
		return nil, err
	}
	if _, err := dec.Token(); err != io.EOF {
		return nil, errTrailing
	}
	return root, nil
}

type jsonErr string

func (e jsonErr) Error() string { return string(e) }

const errTrailing = jsonErr("trailing data after JSON value")

func parseValue(dec *json.Decoder) (*Node, error) {
	tok, err := dec.Token()
	if err != nil {
		return nil, err
	}
	switch t := tok.(type) {
	case json.Delim:
		switch t {
		case '{':
			n := &Node{Kind: "object"}
			for dec.More() {
				kt, err := dec.Token()
				if err != nil {
					return nil, err
				}
				key, ok := kt.(string)
				if !ok {
					return nil, jsonErr("object key is not a string")
				}
				child, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				n.Keys = append(n.Keys, key)
				n.Children = append(n.Children, child)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return n, nil
		case '[':
			n := &Node{Kind: "array"}
			for dec.More() {
				child, err := parseValue(dec)
				if err != nil {
					return nil, err
				}
				n.Children = append(n.Children, child)
			}
			if _, err := dec.Token(); err != nil {
				return nil, err
			}
			return n, nil
		}
		return nil, jsonErr("unexpected delimiter")
	case string:
		return &Node{Kind: "string", Text: t}, nil
	case json.Number:
		return &Node{Kind: "number", Text: string(t)}, nil
	case bool:
		if t {
			return &Node{Kind: "boolean", Text: "true"}, nil
		}
		return &Node{Kind: "boolean", Text: "false"}, nil
	case nil:
		return &Node{Kind: "null", Text: "null"}, nil
	}
	return nil, jsonErr("unexpected token")
}
