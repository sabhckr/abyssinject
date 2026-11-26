// Package redact mirrors abyssinject.core.redaction (see its docstring for the algorithm).
package redact

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"unicode/utf8"

	"abyssinject.local/ingest/internal/rules"
)

const DefaultMaxInputChars = 1_048_576

type Settings struct {
	RedactEmails bool
	RedactIPs    bool
	MaxDisplay   int
	Extra        map[string]bool
}

type Redactor struct {
	key   []byte
	rules *rules.Redaction
	s     Settings
}

type Value struct {
	Display     string
	Redacted    bool
	Kinds       []string
	Fingerprint *string
}

func New(key []byte, r *rules.Redaction, s Settings) *Redactor {
	extra := map[string]bool{}
	for n := range s.Extra {
		extra[NormalizeName(n)] = true
	}
	s.Extra = extra
	return &Redactor{key: key, rules: r, s: s}
}

func (r *Redactor) Fingerprint(v string) string {
	mac := hmac.New(sha256.New, r.key)
	mac.Write([]byte(v))
	return hex.EncodeToString(mac.Sum(nil))[:16]
}

func (r *Redactor) marker(kind, v string) string {
	return fmt.Sprintf("[REDACTED:%s:%s]", kind, r.Fingerprint(v))
}

func NormalizeName(name string) string {
	var b strings.Builder
	for _, c := range strings.ToLower(name) {
		if (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') {
			b.WriteRune(c)
		}
	}
	return b.String()
}

func (r *Redactor) IsSensitiveName(name string) bool {
	n := NormalizeName(name)
	if n == "" {
		return false
	}
	if r.rules.NameExact[n] || r.s.Extra[n] {
		return true
	}
	for _, m := range r.rules.NameSubstrings {
		if strings.Contains(n, m) {
			return true
		}
	}
	return false
}

func luhnValid(text string) bool {
	digits := []int{}
	for _, c := range text {
		if c >= '0' && c <= '9' {
			digits = append(digits, int(c-'0'))
		}
	}
	if len(digits) < 13 || len(digits) > 19 {
		return false
	}
	total := 0
	for i := 0; i < len(digits); i++ {
		d := digits[len(digits)-1-i]
		if i%2 == 1 {
			d *= 2
			if d > 9 {
				d -= 9
			}
		}
		total += d
	}
	return total%10 == 0
}

func (r *Redactor) enabled(p rules.ValuePattern) bool {
	switch p.Setting {
	case "":
		return true
	case "redact_emails":
		return r.s.RedactEmails
	case "redact_ip_addresses":
		return r.s.RedactIPs
	}
	return false
}

type span struct {
	start, order, negLen int
	kind                 string
}

func (r *Redactor) spans(text string) []span {
	var cands []span
	for order, p := range r.rules.ValuePatterns {
		if !r.enabled(p) {
			continue
		}
		for _, loc := range p.Re.FindAllStringSubmatchIndex(text, -1) {
			start, end := loc[2*p.Group], loc[2*p.Group+1]
			if start < 0 || end <= start {
				continue
			}
			if p.Validator == "luhn" && !luhnValid(text[start:end]) {
				continue
			}
			cands = append(cands, span{start, order, -(end - start), p.Kind})
		}
	}
	sort.SliceStable(cands, func(i, j int) bool {
		a, b := cands[i], cands[j]
		if a.start != b.start {
			return a.start < b.start
		}
		if a.order != b.order {
			return a.order < b.order
		}
		if a.negLen != b.negLen {
			return a.negLen < b.negLen
		}
		return a.kind < b.kind
	})
	var out []span
	cursor := 0
	for _, c := range cands {
		if c.start < cursor {
			continue
		}
		out = append(out, c)
		cursor = c.start - c.negLen
	}
	return out
}

// CutRunes returns the first n runes of s.
func CutRunes(s string, n int) string {
	if n <= 0 {
		return ""
	}
	i := 0
	for pos := range s {
		if i == n {
			return s[:pos]
		}
		i++
	}
	return s
}

func (r *Redactor) RedactTextLimit(text string, maxInput int) Value {
	if utf8.RuneCountInString(text) > maxInput {
		text = CutRunes(text, maxInput)
	}
	spans := r.spans(text)
	if len(spans) == 0 {
		return Value{Display: text, Kinds: []string{}}
	}
	var b strings.Builder
	kinds := []string{}
	cursor := 0
	for _, s := range spans {
		end := s.start - s.negLen
		b.WriteString(text[cursor:s.start])
		b.WriteString(r.marker(s.kind, text[s.start:end]))
		kinds = append(kinds, s.kind)
		cursor = end
	}
	b.WriteString(text[cursor:])
	return Value{Display: b.String(), Redacted: true, Kinds: kinds}
}

func (r *Redactor) RedactText(text string) Value {
	return r.RedactTextLimit(text, DefaultMaxInputChars)
}

// RedactWindow mirrors Redactor.redact_window: text[start:end] (byte offsets)
// redacted with text as context; a secret overlapping the window is replaced whole.
func (r *Redactor) RedactWindow(text string, start, end int) Value {
	var b strings.Builder
	kinds := []string{}
	cursor := start
	for _, s := range r.spans(text) {
		spanEnd := s.start - s.negLen
		if spanEnd <= start || s.start >= end {
			continue
		}
		if s.start > cursor {
			b.WriteString(text[cursor:s.start])
		}
		b.WriteString(r.marker(s.kind, text[s.start:spanEnd]))
		kinds = append(kinds, s.kind)
		if spanEnd > cursor {
			cursor = spanEnd
		}
	}
	if cursor < end {
		b.WriteString(text[cursor:end])
	}
	return Value{Display: b.String(), Redacted: len(kinds) > 0, Kinds: kinds}
}

func (r *Redactor) Truncate(text string) string {
	n := utf8.RuneCountInString(text)
	if n <= r.s.MaxDisplay {
		return text
	}
	return fmt.Sprintf("%s…[+%d chars]", CutRunes(text, r.s.MaxDisplay), n-r.s.MaxDisplay)
}

func (r *Redactor) RedactNamedValue(name, value, location string) Value {
	if value == "" {
		return Value{Display: "", Kinds: []string{}}
	}
	if r.rules.AlwaysRedacted[location] {
		kind := location + "_value"
		fp := r.Fingerprint(value)
		return Value{Display: r.marker(kind, value), Redacted: true, Kinds: []string{kind}, Fingerprint: &fp}
	}
	if r.IsSensitiveName(name) {
		fp := r.Fingerprint(value)
		return Value{Display: r.marker("sensitive_name", value), Redacted: true,
			Kinds: []string{"sensitive_name"}, Fingerprint: &fp}
	}
	res := r.RedactText(value)
	out := Value{Display: r.Truncate(res.Display), Redacted: res.Redacted, Kinds: res.Kinds}
	if res.Redacted {
		fp := r.Fingerprint(value)
		out.Fingerprint = &fp
	}
	return out
}
