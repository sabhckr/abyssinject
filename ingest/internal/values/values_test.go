package values

import (
	"reflect"
	"testing"
)

func TestCategorize(t *testing.T) {
	cases := map[string]string{
		"": "empty", "TRUE": "boolean", "-12": "integer", "1.5": "decimal",
		"123e4567-e89b-12d3-a456-426614174000": "uuid", "2026-01-01": "date",
		"2026-01-01T10:00:00Z": "datetime", "a@b.example": "email", "https://x.example/": "url",
		`{"a":1}`: "json", "[1,2": "text", "deadbeef": "hex", "deadbee": "alpha", "deadbee1": "hex",
		"QUJDRA==": "text", "QUJDREVGR0hJSktMTU4=": "base64", "/etc/x": "path", "abc": "alpha", "a_b.c-d": "alphanumeric",
		"x\x01y": "binary", "héllo": "text", "a b": "text",
	}
	for in, want := range cases {
		if got := Categorize(in); got != want {
			t.Errorf("Categorize(%q) = %s, want %s", in, got, want)
		}
	}
}

func TestTraitsOrder(t *testing.T) {
	got := Traits("o'brien -- (x);\x00")
	want := []string{"single_quote", "semicolon", "sql_comment_sequence", "parenthesis", "whitespace", "null_byte"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("Traits = %v, want %v", got, want)
	}
	if len(Traits("plain")) != 0 || Traits("plain") == nil {
		t.Fatal("no traits must be an empty, non-nil slice")
	}
}

func TestPercentDecodeAndLossy(t *testing.T) {
	if got := PercentDecode("a+b%20c%zz%2", true); got != "a b c%zz%2" {
		t.Fatalf("got %q", got)
	}
	if got := Lossy([]byte("a\xff\xfeb")); got != "a��b" {
		t.Fatalf("bytewise replacement expected, got %q", got)
	}
}

func TestParseOrderedKeepsDuplicates(t *testing.T) {
	n, err := ParseOrdered(`{"a": 1, "a": 2.50}`)
	if err != nil || len(n.Keys) != 2 || n.Children[1].Text != "2.50" {
		t.Fatalf("unexpected parse: %+v %v", n, err)
	}
	for _, bad := range []string{`{"a": NaN}`, `{} {}`, `[1,]`, ``} {
		if _, err := ParseOrdered(bad); err == nil {
			t.Errorf("expected error for %q", bad)
		}
	}
}

func TestDetectEncoding(t *testing.T) {
	for raw, want := range map[string]string{"%252F": "double_url", "%2F": "url", "plain": "none"} {
		if got := DetectEncoding(raw, raw); got != want {
			t.Errorf("%q: %s != %s", raw, got, want)
		}
	}
	if DetectEncoding("x", "&amp;") != "html_entity" || DetectEncoding("x", "\\"+"u0041") != "unicode_escape" {
		t.Error("decoded-side encodings not detected")
	}
}
