// Package har mirrors abyssinject.passive.parsers.har.
package har

import (
	"bytes"
	"encoding/json"
	"math"
	"strconv"
	"strings"

	"abyssinject.local/ingest/internal/normalize"
	"abyssinject.local/ingest/internal/values"
)

const MaxDocumentDepth = 64

// InputError marks an invalid document (exit status 2).
type InputError struct{ Msg string }

func (e *InputError) Error() string { return e.Msg }

// Entries validates the whole document (like Python's eager json.loads) and
// returns the raw JSON of every log.entries element, in order. Duplicate keys
// resolve to the last occurrence, as in a Python dict.
func Entries(data []byte) ([]json.RawMessage, error) {
	text := strings.TrimLeft(values.Lossy(data), "\uFEFF")
	if values.NestingDepth(text) > MaxDocumentDepth {
		return nil, &InputError{"HAR document is nested too deeply"}
	}
	doc := []byte(text)
	if !json.Valid(doc) {
		return nil, &InputError{"artifact is not valid HAR JSON"}
	}
	noEntries := &InputError{"HAR document has no log.entries array"}
	var top map[string]json.RawMessage
	if json.Unmarshal(doc, &top) != nil || top == nil {
		return nil, noEntries
	}
	var log map[string]json.RawMessage
	if raw, ok := top["log"]; !ok || json.Unmarshal(raw, &log) != nil || log == nil {
		return nil, noEntries
	}
	raw, ok := log["entries"]
	if !ok || len(bytes.TrimLeft(raw, " \t\r\n")) == 0 || bytes.TrimLeft(raw, " \t\r\n")[0] != '[' {
		return nil, noEntries
	}
	var entries []json.RawMessage
	if err := json.Unmarshal(raw, &entries); err != nil {
		return nil, noEntries
	}
	return entries, nil
}

// Item is either an exchange or a parse-level skip.
type Item struct {
	Exchange   *normalize.RawExchange
	SkipReason string
}

func decodeAny(raw []byte) (any, error) {
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var v any
	if err := dec.Decode(&v); err != nil {
		return nil, err
	}
	return v, nil
}

func obj(v any) map[string]any {
	if m, ok := v.(map[string]any); ok {
		return m
	}
	return nil
}

func str(v any) *string {
	if s, ok := v.(string); ok {
		return &s
	}
	return nil
}

func isIntLiteral(s string) bool { return !strings.ContainsAny(s, ".eE") }

// integer mirrors `type(value) is int`; overflow reports huge=true.
func integer(v any) (val *int64, huge bool) {
	n, ok := v.(json.Number)
	if !ok || !isIntLiteral(string(n)) {
		return nil, false
	}
	i, err := strconv.ParseInt(string(n), 10, 64)
	if err != nil {
		return nil, true
	}
	return &i, false
}

func number(v any) *float64 {
	n, ok := v.(json.Number)
	if !ok {
		return nil
	}
	f, _ := strconv.ParseFloat(string(n), 64)
	if math.IsInf(f, 0) || math.IsNaN(f) || f < 0 {
		return nil
	}
	return &f
}

func pairs(v any) []normalize.Pair {
	out := []normalize.Pair{}
	items, ok := v.([]any)
	if !ok {
		return out
	}
	for _, it := range items {
		m := obj(it)
		if m == nil {
			continue
		}
		name, value := str(m["name"]), str(m["value"])
		if name != nil && value != nil {
			out = append(out, normalize.Pair{Name: *name, Value: *value})
		}
	}
	return out
}

func response(v any, warnings *[]string) *normalize.RawResponse {
	raw := obj(v)
	if raw == nil {
		return nil
	}
	content := obj(raw["content"])
	if content == nil {
		content = map[string]any{}
	}
	resp := &normalize.RawResponse{
		StatusText:  str(raw["statusText"]),
		HTTPVersion: str(raw["httpVersion"]),
		Headers:     pairs(raw["headers"]),
		MimeType:    str(content["mimeType"]),
	}
	if text := str(content["text"]); text != nil {
		if enc, ok := content["encoding"].(string); ok && enc == "base64" {
			if body, ok := normalize.DecodeBase64(*text); ok {
				resp.Body, resp.HasBody = body, true
			} else {
				*warnings = append(*warnings, "response_body_base64_invalid")
			}
		} else {
			resp.Body, resp.HasBody = []byte(*text), true
		}
	}
	if status, _ := integer(raw["status"]); status != nil && *status >= math.MinInt32 && *status <= math.MaxInt32 {
		resp.Status = int(*status)
	} // absent, non-integer or out of range: 0 (the normalizer maps out-of-range to 0 too)
	resp.DeclaredSize, _ = integer(content["size"])
	return resp
}

// ToExchange mirrors entry_to_exchange.
func ToExchange(index int, raw json.RawMessage) Item {
	v, err := decodeAny(raw)
	if err != nil {
		return Item{SkipReason: "invalid_entry"}
	}
	entry := obj(v)
	if entry == nil {
		return Item{SkipReason: "invalid_entry"}
	}
	request := obj(entry["request"])
	if request == nil {
		return Item{SkipReason: "missing_request"}
	}
	method, url := str(request["method"]), str(request["url"])
	if method == nil {
		return Item{SkipReason: "invalid_method"}
	}
	if url == nil {
		return Item{SkipReason: "invalid_url"}
	}
	warnings := []string{}
	post := obj(request["postData"])
	if post == nil {
		post = map[string]any{}
	}
	timings := obj(entry["timings"])
	if timings == nil {
		timings = map[string]any{}
	}
	ex := &normalize.RawExchange{
		SourceIndex:   index,
		Method:        *method,
		URL:           *url,
		HTTPVersion:   str(request["httpVersion"]),
		Headers:       pairs(request["headers"]),
		MimeType:      str(post["mimeType"]),
		StartedAt:     str(entry["startedDateTime"]),
		TotalMs:       number(entry["time"]),
		Timings:       map[string]*float64{},
		ConnectionID:  str(entry["connection"]),
		ServerAddress: str(entry["serverIPAddress"]),
	}
	if text := str(post["text"]); text != nil {
		ex.Body, ex.HasBody = []byte(*text), true
	} else {
		ex.PostParams = pairs(post["params"])
	}
	ex.DeclaredBodySize, _ = integer(request["bodySize"])
	ex.Response = response(entry["response"], &warnings)
	for _, k := range normalize.TimingKeys {
		ex.Timings[k] = number(timings[k])
	}
	ex.Warnings = warnings
	return Item{Exchange: ex}
}
