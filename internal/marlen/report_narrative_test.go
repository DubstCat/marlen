package marlen

import (
	"encoding/json"
	"strings"
	"testing"
)

func validReportNarrative() map[string]any {
	value := make(map[string]any, len(reportNarrativeKeys))
	for _, key := range reportNarrativeKeys {
		value[key] = "Detailed description for " + key
	}
	return value
}

func TestParseReportNarrative(t *testing.T) {
	encoded, err := json.Marshal(map[string]any{"deep_analysis": validReportNarrative(), "ignored": "value"})
	if err != nil {
		t.Fatal(err)
	}
	fields, err := parseReportNarrative("```json\n" + string(encoded) + "\n```")
	if err != nil {
		t.Fatal(err)
	}
	if len(fields) != len(reportNarrativeKeys) {
		t.Fatalf("unexpected field count: %d", len(fields))
	}
	if fields["sample_type"] != "Detailed description for sample_type" {
		t.Fatalf("unexpected sample type: %#v", fields["sample_type"])
	}
	if _, exists := fields["ignored"]; exists {
		t.Fatal("unknown field was retained")
	}
}

func TestParseReportNarrativeRejectsIncompleteOrInvalid(t *testing.T) {
	missing := validReportNarrative()
	delete(missing, "registry")
	encoded, _ := json.Marshal(missing)
	if _, err := parseReportNarrative(string(encoded)); err == nil || !strings.Contains(err.Error(), "registry") {
		t.Fatalf("missing field was not reported: %v", err)
	}
	wrongType := validReportNarrative()
	wrongType["development_tools"] = map[string]any{"framework": "ASP.NET"}
	encoded, _ = json.Marshal(wrongType)
	if _, err := parseReportNarrative(string(encoded)); err == nil || !strings.Contains(err.Error(), "development_tools") {
		t.Fatalf("non-string field was not rejected: %v", err)
	}
	tooLong := validReportNarrative()
	tooLong["base"] = strings.Repeat("x", 4001)
	encoded, _ = json.Marshal(tooLong)
	if _, err := parseReportNarrative(string(encoded)); err == nil || !strings.Contains(err.Error(), "4000") {
		t.Fatalf("oversized field was not rejected: %v", err)
	}
}
