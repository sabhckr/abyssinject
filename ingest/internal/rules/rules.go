// Package rules loads the shared rule files that ship with the Python package
// (src/abyssinject/contracts/rules). There is exactly one copy of the rules.
package rules

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
)

type ValuePattern struct {
	Kind      string
	Re        *regexp.Regexp
	Group     int
	Setting   string
	Validator string
}

type Redaction struct {
	NameSubstrings []string
	NameExact      map[string]bool
	AlwaysRedacted map[string]bool
	ValuePatterns  []ValuePattern
}

type Signature struct {
	ID       string
	Family   string
	Category string
	Re       *regexp.Regexp
}

type rawRedaction struct {
	Version         int      `json:"version"`
	NameSubstrings  []string `json:"sensitive_name_substrings"`
	NameExact       []string `json:"sensitive_name_exact"`
	AlwaysLocations []string `json:"always_redacted_locations"`
	ValuePatterns   []struct {
		Kind      string `json:"kind"`
		Pattern   string `json:"pattern"`
		Group     int    `json:"group"`
		Setting   string `json:"setting"`
		Validator string `json:"validator"`
	} `json:"value_patterns"`
}

type rawSignatures struct {
	Signatures []struct {
		ID       string `json:"id"`
		Family   string `json:"family"`
		Category string `json:"category"`
		Pattern  string `json:"pattern"`
	} `json:"signatures"`
}

func readJSON(dir, name string, into any) error {
	data, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		return err
	}
	return json.Unmarshal(data, into)
}

func Load(dir string) (*Redaction, []Signature, error) {
	var rr rawRedaction
	if err := readJSON(dir, "redaction_rules.json", &rr); err != nil {
		return nil, nil, fmt.Errorf("redaction rules: %w", err)
	}
	red := &Redaction{
		NameSubstrings: rr.NameSubstrings,
		NameExact:      map[string]bool{},
		AlwaysRedacted: map[string]bool{},
	}
	for _, n := range rr.NameExact {
		red.NameExact[n] = true
	}
	for _, l := range rr.AlwaysLocations {
		red.AlwaysRedacted[l] = true
	}
	for _, p := range rr.ValuePatterns {
		re, err := regexp.Compile(p.Pattern)
		if err != nil {
			return nil, nil, fmt.Errorf("pattern %s: %w", p.Kind, err)
		}
		red.ValuePatterns = append(red.ValuePatterns, ValuePattern{p.Kind, re, p.Group, p.Setting, p.Validator})
	}
	var rs rawSignatures
	if err := readJSON(dir, "error_signatures.json", &rs); err != nil {
		return nil, nil, fmt.Errorf("error signatures: %w", err)
	}
	sigs := make([]Signature, 0, len(rs.Signatures))
	for _, s := range rs.Signatures {
		re, err := regexp.Compile(s.Pattern)
		if err != nil {
			return nil, nil, fmt.Errorf("signature %s: %w", s.ID, err)
		}
		sigs = append(sigs, Signature{s.ID, s.Family, s.Category, re})
	}
	return red, sigs, nil
}
