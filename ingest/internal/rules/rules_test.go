package rules

import "testing"

// The rule files are shared with Python; every pattern must compile under RE2.
func TestSharedRulesCompile(t *testing.T) {
	red, sigs, err := Load("../../../src/abyssinject/contracts/rules")
	if err != nil {
		t.Fatal(err)
	}
	if len(red.ValuePatterns) == 0 || len(sigs) == 0 || !red.AlwaysRedacted["cookie"] {
		t.Fatalf("rules look incomplete: %d patterns, %d signatures", len(red.ValuePatterns), len(sigs))
	}
}
