// Package normalize mirrors abyssinject.passive.normalize (the reference).
package normalize

import (
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"abyssinject.local/ingest/internal/redact"
	"abyssinject.local/ingest/internal/rules"
	"abyssinject.local/ingest/internal/structure"
	"abyssinject.local/ingest/internal/values"
)

const (
	Contract          = "abyss.http_message/v1"
	MaxBodyParseBytes = 4 * 1024 * 1024
	MaxParamsPerLoc   = 1000
	MaxJSONPath       = 1024
	MaxPathChars      = 8192
	MaxServerTiming   = 32
)

var (
	TimingKeys      = []string{"blocked", "dns", "connect", "ssl", "send", "wait", "receive"}
	dynamicPathCats = map[string]bool{"integer": true, "decimal": true, "uuid": true, "hex": true,
		"date": true, "datetime": true, "base64": true, "email": true}
	sessionExact = map[string]bool{"sid": true, "jsessionid": true, "phpsessid": true,
		"connectsid": true, "aspsessionid": true}
	reMethod      = regexp.MustCompile(`^[A-Z][A-Z0-9_-]{0,31}$`)
	rePort        = regexp.MustCompile(`^[0-9]{1,5}$`)
	reDecimalText = regexp.MustCompile(`^[0-9]+(?:\.[0-9]+)?$`)
	reISO         = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})(?:\.([0-9]{1,9}))?(Z|[+-][0-9]{2}:?[0-9]{2})$`)
	reNameAttr    = regexp.MustCompile(`(?:^|[; \t])(?i:name)="([^"]*)"`)
	reFilename    = regexp.MustCompile(`(?:^|[; \t])(?i:filename)="([^"]*)"`)
	reBoundary    = regexp.MustCompile(`(?i:boundary)=(?:"([^"]{1,200})"|([^; \t]{1,200}))`)
	reB64         = regexp.MustCompile(`^[A-Za-z0-9+/]*={0,2}$`)
)

// ---- Python string semantics --------------------------------------------------------------

func pySpace(r rune) bool { return unicode.IsSpace(r) || (r >= 0x1c && r <= 0x1f) }

// PyStrip mirrors str.strip() with no arguments.
func PyStrip(s string) string { return strings.TrimFunc(s, pySpace) }

var upperSpecial = map[rune]string{'ß': "SS", 'ﬀ': "FF", 'ﬁ': "FI", 'ﬂ': "FL", 'ﬃ': "FFI",
	'ﬄ': "FFL", 'ﬅ': "ST", 'ﬆ': "ST"}

func pyUpper(s string) string {
	var b strings.Builder
	for _, r := range s {
		if rep, ok := upperSpecial[r]; ok {
			b.WriteString(rep)
		} else {
			b.WriteRune(unicode.ToUpper(r))
		}
	}
	return b.String()
}

func pyLower(s string) string {
	// Python lower-cases U+0130 to "i" + U+0307; Go's simple mapping drops the dot.
	return strings.ToLower(strings.ReplaceAll(s, "İ", "i̇"))
}

func runeLen(s string) int { return utf8.RuneCountInString(s) }

func cut(s string, n int) string { return redact.CutRunes(s, n) }

func strPtr(s string) *string { return &s }

func nonEmpty(s string) *string {
	if s == "" {
		return nil
	}
	return &s
}

func deref(p *string) string {
	if p == nil {
		return ""
	}
	return *p
}

func ContentID(prefix string, parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x1f")))
	return prefix + "_" + hex.EncodeToString(sum[:])[:26]
}

func MessageID(artifactID string, index int) string {
	return ContentID("msg", artifactID, strconv.Itoa(index))
}

// ---- URL / timestamps ---------------------------------------------------------------------

type SplitURL struct {
	Scheme, Host    string
	Port            int
	Path            string
	Query           *string
	UserinfoRemoved bool
}

// validHost mirrors valid_host in passive/normalize.py: ASCII letters, digits, ".", "-",
// "_" and any non-ASCII rune; IPv6 literals hold hex digits, ":" and ".".
func validHost(host string, bracketed bool) bool {
	for _, r := range host {
		switch {
		case bracketed:
			if !(r >= '0' && r <= '9' || r >= 'a' && r <= 'f' || r == ':' || r == '.') {
				return false
			}
		case r >= 0x80, r >= 'a' && r <= 'z', r >= '0' && r <= '9', r == '.', r == '-', r == '_':
		default:
			return false
		}
	}
	return true
}

// displayPath mirrors _display_path: secrets are also looked for in the
// percent-decoded path; when one is found there, the decoded form is shown.
func (n *Normalizer) displayPath(b *builder, path string) string {
	if decoded := values.PercentDecode(path, false); decoded != path {
		if alt := n.R.RedactText(decoded); alt.Redacted {
			return cut(b.note(alt).Display, MaxPathChars)
		}
	}
	return cut(b.text(path), MaxPathChars)
}

func Split(url string) (*SplitURL, error) {
	idx := strings.Index(url, "://")
	if idx <= 0 {
		return nil, &Skip{"invalid_url"}
	}
	scheme := pyLower(url[:idx])
	if scheme != "http" && scheme != "https" {
		return nil, &Skip{"unsupported_scheme"}
	}
	rest := url[idx+3:]
	end := len(rest)
	for _, sep := range []string{"/", "?", "#"} {
		if pos := strings.Index(rest, sep); pos != -1 && pos < end {
			end = pos
		}
	}
	authority, remainder := rest[:end], rest[end:]
	if strings.Contains(authority, "\\") {
		// Browsers read "\\" as "/" in http(s) URLs, so "a.test\\@b.example" is a.test.
		return nil, &Skip{"invalid_url"}
	}
	userinfo := strings.Contains(authority, "@")
	if userinfo {
		authority = authority[strings.LastIndex(authority, "@")+1:]
	}
	var host, portText string
	switch {
	case strings.HasPrefix(authority, "["):
		closeIdx := strings.Index(authority, "]")
		if closeIdx == -1 {
			return nil, &Skip{"invalid_url"}
		}
		host = authority[1:closeIdx]
		portPart := authority[closeIdx+1:]
		if portPart != "" && !strings.HasPrefix(portPart, ":") {
			return nil, &Skip{"invalid_url"}
		}
		if portPart != "" {
			portText = portPart[1:]
		}
	case strings.Contains(authority, ":"):
		i := strings.LastIndex(authority, ":")
		host, portText = authority[:i], authority[i+1:]
	default:
		host = authority
	}
	host = strings.TrimRight(pyLower(host), ".")
	if host == "" || runeLen(host) > 255 || !validHost(host, strings.HasPrefix(authority, "[")) {
		return nil, &Skip{"invalid_url"}
	}
	port := 80
	if scheme == "https" {
		port = 443
	}
	if portText != "" {
		n, err := strconv.Atoi(portText)
		if !rePort.MatchString(portText) || err != nil || n < 1 || n > 65535 {
			return nil, &Skip{"invalid_url"}
		}
		port = n
	}
	if f := strings.Index(remainder, "#"); f != -1 {
		remainder = remainder[:f]
	}
	path := remainder
	var query *string
	if q := strings.Index(remainder, "?"); q != -1 {
		path = remainder[:q]
		query = strPtr(remainder[q+1:])
	}
	if path == "" {
		path = "/"
	}
	return &SplitURL{scheme, host, port, path, query, userinfo}, nil
}

func daysIn(year, month int) int {
	return time.Date(year, time.Month(month)+1, 0, 0, 0, 0, 0, time.UTC).Day()
}

// ParseTimestamp mirrors parse_timestamp (Python datetime validation rules).
func ParseTimestamp(text string) (time.Time, bool) {
	m := reISO.FindStringSubmatch(PyStrip(text))
	if m == nil {
		return time.Time{}, false
	}
	n := make([]int, 7)
	for i := 1; i <= 6; i++ {
		n[i], _ = strconv.Atoi(m[i])
	}
	year, month, day, hour, minute, second := n[1], n[2], n[3], n[4], n[5], n[6]
	frac := (m[7] + "000000")[:6]
	micro, _ := strconv.Atoi(frac)
	if year < 1 || month < 1 || month > 12 || day < 1 || day > daysIn(year, month) ||
		hour > 23 || minute > 59 || second > 59 {
		return time.Time{}, false
	}
	offset := 0
	if zone := m[8]; zone != "Z" {
		digits := strings.ReplaceAll(zone[1:], ":", "")
		h, _ := strconv.Atoi(digits[:2])
		mm, _ := strconv.Atoi(digits[2:])
		offset = h*60 + mm
		if offset >= 24*60 {
			return time.Time{}, false
		}
		if zone[0] == '-' {
			offset = -offset
		}
	}
	t := time.Date(year, time.Month(month), day, hour, minute, second, micro*1000, time.UTC)
	t = t.Add(-time.Duration(offset) * time.Minute)
	if t.Year() < 1 || t.Year() > 9999 {
		return time.Time{}, false
	}
	return t, true
}

func FormatTimestamp(t time.Time) string {
	if t.Nanosecond() == 0 {
		return t.Format("2006-01-02T15:04:05Z")
	}
	return t.Format("2006-01-02T15:04:05.000000Z")
}

func HeaderValues(headers []Pair, name string) []string {
	lowered := pyLower(name)
	var out []string
	for _, h := range headers {
		if pyLower(h.Name) == lowered {
			out = append(out, h.Value)
		}
	}
	return out
}

// DecodeBase64 mirrors base64.b64decode(text, validate=True) (non-strict padding).
func DecodeBase64(text string) ([]byte, bool) {
	if !reB64.MatchString(text) {
		return nil, false
	}
	data := strings.TrimRight(text, "=")
	pads := len(text) - len(data)
	switch len(data) % 4 {
	case 1:
		return nil, false
	case 2:
		if pads != 2 {
			return nil, false
		}
	case 3:
		if pads < 1 {
			return nil, false
		}
	}
	out, err := base64.RawStdEncoding.DecodeString(data)
	if err != nil {
		return nil, false
	}
	return out, true
}

// ---- builder ------------------------------------------------------------------------------

type builder struct {
	r        *redact.Redactor
	counts   map[string]int
	warnings map[string]bool
}

// text mirrors _MessageBuilder.text: free text with embedded secrets replaced.
func (b *builder) text(s string) string { return b.note(b.r.RedactText(s)).Display }

// name mirrors _MessageBuilder.name: parameter names can carry secrets too.
func (b *builder) name(s string) string { return values.ClipName(b.text(s)) }

func (b *builder) note(v redact.Value) redact.Value {
	for _, k := range v.Kinds {
		b.counts[k]++
	}
	return v
}

type locList struct {
	b        *builder
	location string
	items    []Parameter
	seen     map[string]int
}

func newLoc(b *builder, location string) *locList {
	return &locList{b: b, location: location, items: []Parameter{}, seen: map[string]int{}}
}

func (l *locList) full() bool {
	if len(l.items) >= MaxParamsPerLoc {
		l.b.warnings[l.location+"_param_limit"] = true
		return true
	}
	return false
}

func (l *locList) add(name, raw, decoded string, jsonPath *string, literalCat string) {
	if l.full() {
		return
	}
	occ := l.seen[name]
	l.seen[name]++
	red := l.b.note(l.b.r.RedactNamedValue(name, decoded, l.location))
	cat := literalCat
	if cat == "" {
		cat = values.Categorize(decoded)
	}
	var jp *string
	if jsonPath != nil {
		jp = strPtr(cut(l.b.text(*jsonPath), MaxJSONPath))
	}
	l.items = append(l.items, Parameter{
		Name: l.b.name(name), Location: l.location, Position: len(l.items), Occurrence: occ,
		JSONPath: jp, ValueDisplay: red.Display, ValueCategory: cat,
		ValueLength: runeLen(decoded), Encoding: values.DetectEncoding(raw, decoded),
		Traits: values.Traits(decoded), Redacted: red.Redacted, Fingerprint: red.Fingerprint,
	})
}

// ---- normalizer ---------------------------------------------------------------------------

type Normalizer struct {
	R            *redact.Redactor
	Signatures   []rules.Signature
	ArtifactID   string
	SourceFormat string
	MaxJSONDepth int
}

func (n *Normalizer) Normalize(ex *RawExchange) (*Message, error) {
	b := &builder{r: n.R, counts: map[string]int{}, warnings: map[string]bool{}}
	for _, w := range ex.Warnings {
		b.warnings[w] = true
	}
	method := pyUpper(PyStrip(ex.Method))
	if !reMethod.MatchString(method) {
		return nil, &Skip{"invalid_method"}
	}
	url, err := Split(PyStrip(ex.URL))
	if err != nil {
		return nil, err
	}
	if url.UserinfoRemoved {
		b.warnings["userinfo_removed"] = true
	}
	params := []Parameter{}
	params = append(params, n.pathParams(b, url.Path)...)
	query := newLoc(b, "query")
	for _, p := range values.ParseURLEncoded(deref(url.Query)) {
		query.add(values.PercentDecode(p.Name, true), p.Value, values.PercentDecode(p.Value, true), nil, "")
	}
	params = append(params, query.items...)
	contentType := contentTypeOf(ex.Headers, ex.MimeType)
	params = append(params, n.bodyParams(b, ex, deref(contentType))...)

	cookies := newLoc(b, "cookie")
	var sessionFP *string
	for _, header := range HeaderValues(ex.Headers, "cookie") {
		for _, piece := range strings.Split(header, ";") {
			piece = strings.Trim(piece, " \t")
			if piece == "" {
				continue
			}
			name, value, _ := strings.Cut(piece, "=")
			name, value = strings.Trim(name, " \t"), strings.Trim(value, " \t")
			cookies.add(name, value, value, nil, "")
			if sessionFP == nil && value != "" && isSessionCookie(name) {
				sessionFP = strPtr(n.R.Fingerprint(value))
			}
		}
	}
	params = append(params, cookies.items...)
	if sessionFP == nil {
		if auth := HeaderValues(ex.Headers, "authorization"); len(auth) > 0 && auth[0] != "" {
			sessionFP = strPtr(n.R.Fingerprint(auth[0]))
		}
	}

	req := Request{
		Method: method, Scheme: url.Scheme, Host: url.Host, Port: url.Port,
		Path:        n.displayPath(b, url.Path),
		HTTPVersion: nonEmpty(cut(deref(ex.HTTPVersion), 16)),
		Headers:     n.headers(b, ex.Headers),
		Parameters:  params,
		ContentType: contentType,
		BodySize:    bodySize(ex.DeclaredBodySize, ex.Body, ex.HasBody),
		BodySHA256:  sha(ex.Body, ex.HasBody),
	}
	resp, timingEntries := n.response(b, ex.Response)
	var startedAt *string
	if ex.StartedAt != nil && *ex.StartedAt != "" {
		if t, ok := ParseTimestamp(*ex.StartedAt); ok {
			startedAt = strPtr(FormatTimestamp(t))
		} else {
			b.warnings["invalid_started_at"] = true
		}
	}
	timing := Timing{TotalMs: ex.TotalMs, ServerTiming: timingEntries}
	targets := []**float64{&timing.BlockedMs, &timing.DNSMs, &timing.ConnectMs, &timing.SSLMs,
		&timing.SendMs, &timing.WaitMs, &timing.ReceiveMs}
	for i, k := range TimingKeys {
		*targets[i] = ex.Timings[k]
	}
	total := 0
	for _, c := range b.counts {
		total += c
	}
	warnings := make([]string, 0, len(b.warnings))
	for w := range b.warnings {
		warnings = append(warnings, w)
	}
	sort.Strings(warnings)
	var serverAddr *string
	if ex.ServerAddress != nil {
		serverAddr = nonEmpty(cut(strings.Trim(*ex.ServerAddress, "[]"), 64))
	}
	return &Message{
		Contract: Contract, MessageID: MessageID(n.ArtifactID, ex.SourceIndex),
		ArtifactID: n.ArtifactID, SourceFormat: n.SourceFormat, SourceIndex: ex.SourceIndex,
		StartedAt: startedAt, ConnectionID: nonEmpty(cut(deref(ex.ConnectionID), 128)),
		ServerAddress: serverAddr, SessionFingerprint: sessionFP,
		Request: req, Response: resp, Timing: timing,
		Redaction: Redaction{Applied: total > 0, Counts: b.counts},
		Warnings:  warnings,
	}, nil
}

func isSessionCookie(name string) bool {
	normalized := redact.NormalizeName(name)
	return strings.Contains(normalized, "sess") || sessionExact[normalized]
}

// rawContentType is the first Content-Type header (else the MIME type), case preserved.
func rawContentType(headers []Pair, fallback *string) string {
	value := deref(fallback)
	if vs := HeaderValues(headers, "content-type"); len(vs) > 0 {
		value = vs[0]
	}
	return strings.Trim(value, " \t")
}

func contentTypeOf(headers []Pair, fallback *string) *string {
	return nonEmpty(cut(pyLower(rawContentType(headers, fallback)), 256))
}

func bodySize(declared *int64, body []byte, hasBody bool) int64 {
	if declared != nil && *declared >= 0 {
		return *declared
	}
	if hasBody {
		return int64(len(body))
	}
	return 0
}

func sha(body []byte, hasBody bool) *string {
	if !hasBody {
		return nil
	}
	sum := sha256.Sum256(body)
	return strPtr(hex.EncodeToString(sum[:]))
}

func (n *Normalizer) headers(b *builder, headers []Pair) []Header {
	out := []Header{}
	for _, h := range headers {
		red := b.note(n.R.RedactNamedValue(h.Name, h.Value, "header"))
		out = append(out, Header{cut(h.Name, 256), red.Display, red.Redacted, red.Fingerprint})
	}
	return out
}

func (n *Normalizer) pathParams(b *builder, path string) []Parameter {
	found := newLoc(b, "path")
	index := 0
	for _, segment := range strings.Split(path, "/") {
		if segment == "" {
			continue
		}
		decoded := values.PercentDecode(segment, false)
		if dynamicPathCats[values.Categorize(decoded)] {
			found.add(fmt.Sprintf("path[%d]", index), segment, decoded, nil, "")
		}
		index++
	}
	return found.items
}

func (n *Normalizer) bodyParams(b *builder, ex *RawExchange, ct string) []Parameter {
	if !ex.HasBody {
		if len(ex.PostParams) > 0 {
			b.warnings["post_params_without_text"] = true
			form := newLoc(b, "form")
			for _, p := range ex.PostParams {
				form.add(values.PercentDecode(p.Name, true), p.Value, values.PercentDecode(p.Value, true), nil, "")
			}
			return form.items
		}
		return nil
	}
	if len(ex.Body) > MaxBodyParseBytes {
		b.warnings["request_body_too_large"] = true
		return nil
	}
	text := values.Lossy(ex.Body)
	switch {
	case strings.Contains(ct, "application/x-www-form-urlencoded"):
		form := newLoc(b, "form")
		for _, p := range values.ParseURLEncoded(text) {
			form.add(values.PercentDecode(p.Name, true), p.Value, values.PercentDecode(p.Value, true), nil, "")
		}
		return form.items
	case strings.Contains(ct, "json"):
		return n.jsonParams(b, text)
	case strings.Contains(ct, "multipart/form-data"):
		// The boundary is case-sensitive: take it from the unlowered header value.
		return n.multipartParams(b, text, rawContentType(ex.Headers, ex.MimeType))
	}
	return nil
}

type jframe struct {
	node       *values.Node
	path, name string
}

func (n *Normalizer) jsonParams(b *builder, text string) []Parameter {
	found := newLoc(b, "json")
	if values.NestingDepth(text) > n.MaxJSONDepth {
		b.warnings["json_too_deep"] = true
		return nil
	}
	root, err := values.ParseOrdered(text)
	if err != nil {
		b.warnings["json_body_invalid"] = true
		return nil
	}
	stack := []jframe{{root, "$", "$"}}
	for len(stack) > 0 {
		f := stack[len(stack)-1]
		stack = stack[:len(stack)-1]
		switch f.node.Kind {
		case "object":
			for i := len(f.node.Children) - 1; i >= 0; i-- {
				key := f.node.Keys[i]
				stack = append(stack, jframe{f.node.Children[i], f.path + "." + key, key})
			}
		case "array":
			for i := len(f.node.Children) - 1; i >= 0; i-- {
				stack = append(stack, jframe{f.node.Children[i], fmt.Sprintf("%s[%d]", f.path, i), f.name})
			}
		default:
			if found.full() {
				return found.items
			}
			jp := strPtr(f.path)
			if f.node.Kind == "string" {
				found.add(f.name, f.node.Text, f.node.Text, jp, "")
			} else {
				found.add(f.name, f.node.Text, f.node.Text, jp, values.CategorizeJSONLiteral(f.node.Text))
			}
		}
	}
	return found.items
}

func (n *Normalizer) multipartParams(b *builder, text, rawCT string) []Parameter {
	m := reBoundary.FindStringSubmatch(rawCT)
	if m == nil {
		b.warnings["multipart_boundary_missing"] = true
		return nil
	}
	boundary := m[1]
	if boundary == "" {
		boundary = m[2]
	}
	found := newLoc(b, "multipart")
	pieces := strings.Split(text, "--"+boundary)
	for _, piece := range pieces[1:] {
		if strings.HasPrefix(piece, "--") {
			break
		}
		if strings.HasPrefix(piece, "\r\n") {
			piece = piece[2:]
		} else if strings.HasPrefix(piece, "\n") {
			piece = piece[1:]
		}
		sep, sepLen := strings.Index(piece, "\r\n\r\n"), 4
		if sep == -1 {
			sep, sepLen = strings.Index(piece, "\n\n"), 2
		}
		if sep == -1 {
			b.warnings["multipart_part_malformed"] = true
			continue
		}
		head, value := piece[:sep], piece[sep+sepLen:]
		if strings.HasSuffix(value, "\r\n") {
			value = value[:len(value)-2]
		} else if strings.HasSuffix(value, "\n") {
			value = value[:len(value)-1]
		}
		disposition := ""
		for _, line := range strings.Split(strings.ReplaceAll(head, "\r\n", "\n"), "\n") {
			key, rest, _ := strings.Cut(line, ":")
			if pyLower(strings.Trim(key, " \t")) == "content-disposition" {
				disposition = rest
				break
			}
		}
		nm := reNameAttr.FindStringSubmatch(disposition)
		if nm == nil {
			b.warnings["multipart_part_unnamed"] = true
			continue
		}
		name := nm[1]
		if reFilename.MatchString(disposition) {
			if found.full() {
				break
			}
			found.items = append(found.items, Parameter{
				Name: b.name(name), Location: "multipart", Position: len(found.items),
				Occurrence: found.seen[name], ValueDisplay: "[file]", ValueCategory: "binary",
				ValueLength: runeLen(value), Encoding: "none", Traits: []string{},
			})
			found.seen[name]++
			continue
		}
		found.add(name, value, value, nil, "")
	}
	return found.items
}

func (n *Normalizer) response(b *builder, raw *RawResponse) (*Response, []ServerTiming) {
	if raw == nil {
		return nil, []ServerTiming{}
	}
	contentType := contentTypeOf(raw.Headers, raw.MimeType)
	st, text := structure.Analyze(raw.Body, raw.HasBody, deref(contentType), n.R.Fingerprint, n.MaxJSONDepth)
	matches := []structure.Match{}
	if text != nil {
		var reds []redact.Value
		matches, reds = structure.Scan(*text, n.Signatures, n.R)
		for _, r := range reds {
			b.note(r)
		}
	}
	entries := n.serverTiming(b, HeaderValues(raw.Headers, "server-timing"))
	status := raw.Status
	if status < 0 || status > 999 {
		status = 0
	}
	declared := raw.DeclaredSize
	if raw.HasBody {
		declared = nil
	}
	return &Response{
		Status: status, StatusText: nonEmpty(cut(deref(raw.StatusText), 256)),
		HTTPVersion: nonEmpty(cut(deref(raw.HTTPVersion), 16)),
		Headers:     n.headers(b, raw.Headers), ContentType: contentType,
		BodySize: bodySize(declared, raw.Body, raw.HasBody), BodySHA256: sha(raw.Body, raw.HasBody),
		BodyAvailable: raw.HasBody, Structure: st, ErrorSignatures: matches,
	}, entries
}

func (n *Normalizer) serverTiming(b *builder, vals []string) []ServerTiming {
	entries := []ServerTiming{}
	for _, value := range vals {
		for _, item := range strings.Split(value, ",") {
			if len(entries) >= MaxServerTiming {
				b.warnings["server_timing_limit"] = true
				return entries
			}
			parts := strings.Split(item, ";")
			name := strings.Trim(parts[0], " \t")
			if name == "" {
				continue
			}
			var duration *float64
			var description *string
			for _, part := range parts[1:] {
				key, rawVal, _ := strings.Cut(part, "=")
				key, rawVal = pyLower(strings.Trim(key, " \t")), strings.Trim(rawVal, " \t")
				if key == "dur" && reDecimalText.MatchString(rawVal) {
					if f, err := strconv.ParseFloat(rawVal, 64); err == nil {
						duration = &f
					}
				} else if key == "desc" {
					t := rawVal
					if len(rawVal) >= 2 && rawVal[0] == '"' && rawVal[len(rawVal)-1] == '"' {
						t = rawVal[1 : len(rawVal)-1]
					}
					description = nonEmpty(cut(b.note(n.R.RedactText(t)).Display, 256))
				}
			}
			entries = append(entries, ServerTiming{cut(name, 128), duration, description})
		}
	}
	return entries
}
