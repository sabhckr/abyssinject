// Package structure mirrors abyssinject.passive.structure and .signatures.
package structure

import (
	"crypto/sha256"
	"encoding/hex"
	"regexp"
	"sort"
	"strings"
	"unicode/utf8"

	"abyssinject.local/ingest/internal/redact"
	"abyssinject.local/ingest/internal/rules"
	"abyssinject.local/ingest/internal/values"
)

const (
	AnalysisBytes = 2 * 1024 * 1024
	MaxTags       = 100_000
	MaxTextLines  = 200
	ContextChars  = 80
	ExcerptChars  = 400
	// SecretContextChars mirrors SECRET_CONTEXT_CHARS in passive/signatures.py.
	SecretContextChars = 4096
	MaxMatches         = 10
)

var (
	voidHTML = map[string]bool{"area": true, "base": true, "br": true, "col": true, "embed": true,
		"hr": true, "img": true, "input": true, "link": true, "meta": true, "param": true,
		"source": true, "track": true, "wbr": true}
	reTag     = regexp.MustCompile(`<(/?)([A-Za-z][A-Za-z0-9:-]{0,63})[^<>]{0,1000}?(/?)>`)
	reTitle   = regexp.MustCompile(`<(?i:title)[^>]{0,200}>([^<]{0,512})</(?i:title)`)
	reDigits  = regexp.MustCompile(`[0-9]+`)
	reLetters = regexp.MustCompile(`[A-Za-z]+`)
	reWS      = regexp.MustCompile(`[ \t\r\n]+`)
)

// Structure is the ResponseStructure contract.
type Structure struct {
	Kind             string  `json:"kind"`
	Fingerprint      string  `json:"fingerprint"`
	ElementCount     int     `json:"element_count"`
	Depth            int     `json:"depth"`
	TitleFingerprint *string `json:"title_fingerprint"`
}

// Match is the ErrorSignatureMatch contract.
type Match struct {
	SignatureID string `json:"signature_id"`
	Family      string `json:"family"`
	Category    string `json:"category"`
	Excerpt     string `json:"excerpt"`
}

func ShortHash(text string) string {
	sum := sha256.Sum256([]byte(text))
	return hex.EncodeToString(sum[:])[:16]
}

func simple(kind string) *Structure {
	return &Structure{Kind: kind, Fingerprint: ShortHash(kind)}
}

type frame struct {
	node  *values.Node
	path  string
	level int
}

func jsonSkeleton(root *values.Node) (string, int, int) {
	paths := map[string]bool{}
	count, deepest := 0, 0
	stack := []frame{{root, "$", 0}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		count++
		paths[f.path+":"+f.node.Kind] = true
		switch f.node.Kind {
		case "object":
			if f.level+1 > deepest {
				deepest = f.level + 1
			}
			for i, child := range f.node.Children {
				stack = append(stack, frame{child, f.path + "." + f.node.Keys[i], f.level + 1})
			}
		case "array":
			if f.level+1 > deepest {
				deepest = f.level + 1
			}
			for _, child := range f.node.Children {
				stack = append(stack, frame{child, f.path + "[]", f.level + 1})
			}
		}
	}
	keys := make([]string, 0, len(paths))
	for k := range paths {
		keys = append(keys, k)
	}
	sort.Strings(keys) // byte order == code point order for valid UTF-8
	return strings.Join(keys, "\n"), count, deepest
}

func markupSkeleton(text string, html bool) (string, int, int) {
	var sequence, stack []string
	deepest, count := 0, 0
	for _, m := range reTag.FindAllStringSubmatchIndex(text, -1) {
		if count >= MaxTags {
			break
		}
		closing := m[3] > m[2]
		name := text[m[4]:m[5]]
		selfClosing := m[7] > m[6]
		if html {
			name = strings.ToLower(name)
		}
		if closing {
			for _, s := range stack {
				if s == name {
					for len(stack) > 0 {
						top := stack[len(stack)-1]
						stack = stack[:len(stack)-1]
						if top == name {
							break
						}
					}
					break
				}
			}
			continue
		}
		count++
		if len(sequence) == 0 || sequence[len(sequence)-1] != name {
			sequence = append(sequence, name)
		}
		if selfClosing || (html && voidHTML[name]) {
			continue
		}
		stack = append(stack, name)
		if len(stack) > deepest {
			deepest = len(stack)
		}
	}
	return strings.Join(sequence, "\n"), count, deepest
}

func textSkeleton(text string) (string, int) {
	lines := strings.Split(text, "\n")
	n := len(lines)
	if len(lines) > MaxTextLines {
		lines = lines[:MaxTextLines]
	}
	shapes := make([]string, len(lines))
	for i, line := range lines {
		shape := reLetters.ReplaceAllString(reDigits.ReplaceAllString(strings.TrimRight(line, "\r"), "0"), "a")
		shapes[i] = redact.CutRunes(shape, 80)
	}
	return strings.Join(shapes, "\n"), n
}

func hasPrefix(head string, prefixes ...string) bool {
	for _, p := range prefixes {
		if strings.HasPrefix(head, p) {
			return true
		}
	}
	return false
}

// Analyze returns the structure and the analysis text (nil when not textual).
func Analyze(body []byte, hasBody bool, contentType string, fingerprint func(string) string,
	maxJSONDepth int) (*Structure, *string) {
	if !hasBody {
		return nil, nil
	}
	data := body
	if len(data) > AnalysisBytes {
		data = data[:AnalysisBytes]
	}
	if len(data) == 0 {
		return simple("empty"), nil
	}
	head1k := data
	if len(head1k) > 1024 {
		head1k = head1k[:1024]
	}
	if strings.IndexByte(string(head1k), 0) >= 0 {
		return simple("binary"), nil
	}
	text := values.Lossy(data)
	ct := strings.ToLower(contentType)
	head := strings.ToLower(redact.CutRunes(strings.TrimLeft(text, " \t\r\n"), 64))

	if strings.Contains(ct, "json") || hasPrefix(head, "{", "[") {
		if values.NestingDepth(text) <= maxJSONDepth {
			if root, err := values.ParseOrdered(text); err == nil {
				skeleton, count, deepest := jsonSkeleton(root)
				return &Structure{Kind: "json", Fingerprint: ShortHash(skeleton),
					ElementCount: count, Depth: deepest}, &text
			}
		}
	}
	isHTML := strings.Contains(ct, "html") || hasPrefix(head, "<!doctype html", "<html")
	if isHTML || strings.Contains(ct, "xml") || strings.HasPrefix(head, "<?xml") {
		skeleton, count, deepest := markupSkeleton(text, isHTML)
		var titleFP *string
		if isHTML {
			if m := reTitle.FindStringSubmatch(text); m != nil {
				stripped := strings.Trim(m[1], " \t\r\n")
				if stripped != "" {
					fp := fingerprint(stripped)
					titleFP = &fp
				}
			}
		}
		kind := "xml"
		if isHTML {
			kind = "html"
		}
		return &Structure{Kind: kind, Fingerprint: ShortHash(skeleton), ElementCount: count,
			Depth: deepest, TitleFingerprint: titleFP}, &text
	}
	if !utf8.Valid(data) {
		return simple("binary"), nil
	}
	skeleton, lines := textSkeleton(text)
	return &Structure{Kind: "text", Fingerprint: ShortHash(skeleton), ElementCount: lines}, &text
}

func backRunes(s string, pos, n int) int {
	for ; n > 0 && pos > 0; n-- {
		_, size := utf8.DecodeLastRuneInString(s[:pos])
		pos -= size
	}
	return pos
}

func forwardRunes(s string, pos, n int) int {
	for ; n > 0 && pos < len(s); n-- {
		_, size := utf8.DecodeRuneInString(s[pos:])
		pos += size
	}
	return pos
}

// Scan mirrors signatures.scan: first match per signature, redacted excerpt.
func Scan(text string, sigs []rules.Signature, r *redact.Redactor) ([]Match, []redact.Value) {
	matches := []Match{}
	var reds []redact.Value
	for _, sig := range sigs {
		if len(matches) >= MaxMatches {
			break
		}
		loc := sig.Re.FindStringIndex(text)
		if loc == nil {
			continue
		}
		// Mirrors signatures.scan: secrets are looked for in a wider slice than the excerpt.
		wideStart := backRunes(text, loc[0], ContextChars+SecretContextChars)
		wide := text[wideStart:forwardRunes(text, loc[1], ContextChars+SecretContextChars)]
		windowStart := backRunes(text, loc[0], ContextChars) - wideStart
		windowEnd := forwardRunes(text, loc[1], ContextChars) - wideStart
		red := r.RedactWindow(wide, windowStart, windowEnd)
		reds = append(reds, red)
		collapsed := strings.Trim(reWS.ReplaceAllString(red.Display, " "), " ")
		matches = append(matches, Match{sig.ID, sig.Family, sig.Category, redact.CutRunes(collapsed, ExcerptChars)})
	}
	return matches, reds
}
