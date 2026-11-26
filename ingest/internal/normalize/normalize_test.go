package normalize

import "testing"

func TestSplit(t *testing.T) {
	u, err := Split("HTTPS://user:pw@Shop.Example.:8443/a?b=1#frag")
	if err != nil || u.Scheme != "https" || u.Host != "shop.example" || u.Port != 8443 ||
		u.Path != "/a" || *u.Query != "b=1" || !u.UserinfoRemoved {
		t.Fatalf("unexpected split: %+v %v", u, err)
	}
	for url, reason := range map[string]string{
		"ftp://x/": "unsupported_scheme", "x.example/": "invalid_url",
		"http://x:70000/": "invalid_url", "http://[::1/": "invalid_url", "http://:80/": "invalid_url",
	} {
		_, err := Split(url)
		if s, ok := err.(*Skip); !ok || s.Reason != reason {
			t.Errorf("%s: got %v, want %s", url, err, reason)
		}
	}
}

func TestParseTimestamp(t *testing.T) {
	ok := map[string]string{
		"2026-01-01T10:00:00Z":            "2026-01-01T10:00:00Z",
		"2026-01-01T10:00:00.5-0130":      "2026-01-01T11:30:00.500000Z",
		"2026-01-01T00:00:00+05:75":       "2025-12-31T17:45:00Z",
		" 2026-01-01T10:00:00.123456789Z": "2026-01-01T10:00:00.123456Z",
	}
	for in, want := range ok {
		got, valid := ParseTimestamp(in)
		if !valid || FormatTimestamp(got) != want {
			t.Errorf("%q: got %v %v, want %s", in, FormatTimestamp(got), valid, want)
		}
	}
	for _, bad := range []string{"2026-02-30T00:00:00Z", "2026-01-01T10:00:00+2400",
		"0001-01-01T00:00:00+01:00", "2026-01-01T24:00:00Z", "2026-01-01"} {
		if _, valid := ParseTimestamp(bad); valid {
			t.Errorf("%q should be invalid", bad)
		}
	}
}

func TestDecodeBase64MatchesPythonValidate(t *testing.T) {
	good := map[string]string{"QUJDRA==": "ABCD", "QUI=": "AB", "QUI==": "AB", "QUJD=": "ABC", "": ""}
	for in, want := range good {
		if got, ok := DecodeBase64(in); !ok || string(got) != want {
			t.Errorf("%q: got %q %v", in, got, ok)
		}
	}
	for _, bad := range []string{"QQ=", "QUJDRA", "QUJD\nRA==", "Q", "QQ===", "QQ==QQ=="} {
		if _, ok := DecodeBase64(bad); ok {
			t.Errorf("%q should be rejected", bad)
		}
	}
}

func TestPythonStringSemantics(t *testing.T) {
	if PyStrip("\x1c get  ") != "get" {
		t.Error("str.strip() treats U+001C..U+001F as whitespace")
	}
	if pyUpper("streß") != "STRESS" {
		t.Error("str.upper() expands sharp s")
	}
	if pyLower("İX") != "i̇x" {
		t.Error("str.lower() keeps the combining dot of U+0130")
	}
}
