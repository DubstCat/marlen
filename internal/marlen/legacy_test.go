package marlen

import (
	"fmt"
	"strings"
	"testing"
)

func TestParseAIResult(t *testing.T) {
	result, err := parseAIResult("```json\n{\"verdict\":\"suspicious\",\"confidence\":\"medium\",\"reason\":\"Static indicators require review.\"}\n```")
	if err != nil {
		t.Fatal(err)
	}
	if result.Verdict != "suspicious" || result.Confidence != "medium" {
		t.Fatalf("unexpected result: %+v", result)
	}
}

func TestParseAIResultRejectsInvalid(t *testing.T) {
	for _, input := range []string{"not json", "{\"verdict\":\"safe\",\"confidence\":\"high\",\"reason\":\"x\"}", "{\"verdict\":\"unknown\",\"confidence\":\"low\"}"} {
		if _, err := parseAIResult(input); err == nil {
			t.Fatalf("expected error for %q", input)
		}
	}
}

func TestSelectPromptStringsIsBounded(t *testing.T) {
	records := make([]any, 150)
	for index := range records {
		records[index] = map[string]any{"value": "http://example.test/" + strings.Repeat("x", 700)}
	}
	selected := selectPromptStrings(map[string]any{"records": records})
	if len(selected) != 1 {
		t.Fatalf("duplicate values were not deduplicated: %d", len(selected))
	}
	if len([]rune(selected[0])) > 512+len("\n...[truncated by MARLEN]") {
		t.Fatalf("string was not compacted: %d runes", len([]rune(selected[0])))
	}
	for index := range records {
		records[index] = map[string]any{"value": fmt.Sprintf("http://example.test/%d", index)}
	}
	selected = selectPromptStrings(map[string]any{"records": records})
	if len(selected) != 60 {
		t.Fatalf("unexpected suspicious string budget: %d", len(selected))
	}
}

func TestNormalizePermissionMode(t *testing.T) {
	for input, expected := range map[string]string{
		"": "always", "always": "always", "needed": "needed", "never": "never",
		"invalid": "always", "ALWAYS": "always",
	} {
		if actual := normalizePermissionMode(input); actual != expected {
			t.Errorf("normalizePermissionMode(%q)=%q, expected %q", input, actual, expected)
		}
	}
}

func TestValidCaseID(t *testing.T) {
	valid := []string{"CASE-001", "CASE-20261203-120807-e167b1", "abc_123.test"}
	for _, value := range valid {
		if !validCaseID(value) {
			t.Errorf("expected valid: %s", value)
		}
	}
	invalid := []string{"", "../escape", "bad/id", ".", "a b"}
	for _, value := range invalid {
		if validCaseID(value) {
			t.Errorf("expected invalid: %s", value)
		}
	}
}

func TestSafeFilename(t *testing.T) {
	if got := safeFilename(`..\..\evil.exe`); got != "evil.exe" {
		t.Fatalf("unexpected filename: %s", got)
	}
	if got := safeFilename(""); got != "sample.upload" {
		t.Fatalf("unexpected empty filename: %s", got)
	}
}
