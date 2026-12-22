package marlen

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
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

func TestPromptDocumentsDerivedArtifactsAndPythonLimits(t *testing.T) {
	root := t.TempDir()
	caseID := "CASE-PROMPT-RULES"
	sha := strings.Repeat("d", 64)
	caseDir := filepath.Join(root, "cases", caseID)
	staticDir := filepath.Join(caseDir, "artifacts", "static", sha)
	if err := os.MkdirAll(staticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"schema_version": 1, "case_id": caseID, "samples": []any{map[string]any{"sha256": sha, "original_name": "container.zip", "size": 1, "analyses": map[string]any{}}}}
	encoded, _ := json.Marshal(manifest)
	if err := os.WriteFile(filepath.Join(caseDir, "case.json"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	prompt, _, err := (&Legacy{Root: root}).buildPrompt(caseID, sha)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{
		"only when they are actually configured and exposed",
		"full sha256 as sample_sha256",
		"marlen_unpack targets the registered original sample",
		"fresh, ephemeral, network-locked REMnux sandbox",
		"After 2–3 targeted attempts fail",
		"make bounded attempts to statically unpack",
	} {
		if !strings.Contains(prompt, expected) {
			t.Fatalf("prompt is missing %q", expected)
		}
	}
}

func TestParseChatVerdictUpdateRequiresExplicitMarkerAndWholeJSON(t *testing.T) {
	valid := `{"marlen_action":"update_ai_verdict","verdict":"malicious","confidence":"high","reason":"code-backed evidence"}`
	result, matched, err := parseChatVerdictUpdate("```json\n" + valid + "\n```")
	if err != nil || !matched || result.Verdict != "malicious" {
		t.Fatalf("valid update was rejected: matched=%v result=%+v err=%v", matched, result, err)
	}
	for _, input := range []string{
		"ordinary response",
		`{"verdict":"malicious","confidence":"high","reason":"missing marker"}`,
		"Explanation:\n" + valid,
		valid + "\nadditional text",
		`[{"marlen_action":"update_ai_verdict"}]`,
	} {
		if _, matched, err := parseChatVerdictUpdate(input); matched || err != nil {
			t.Fatalf("ordinary chat must not trigger report update: matched=%v err=%v input=%q", matched, err, input)
		}
	}
	markedInvalid := `{"marlen_action":"update_ai_verdict","verdict":"safe","confidence":"high","reason":"x"}`
	if _, matched, err := parseChatVerdictUpdate(markedInvalid); !matched || err == nil {
		t.Fatalf("marked invalid verdict must be visible: matched=%v err=%v", matched, err)
	}
}

func TestApplyChatVerdictUpdatePreservesAndExtendsProvenance(t *testing.T) {
	root := t.TempDir()
	caseID := "CASE-CHAT-UPDATE"
	sha := strings.Repeat("a", 64)
	caseDir := filepath.Join(root, "cases", caseID)
	staticDir := filepath.Join(caseDir, "artifacts", "static", sha)
	if err := os.MkdirAll(staticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	baseline := AIAnalysisRecord{
		SchemaVersion: 1,
		Engine:        "test-engine",
		CaseID:        caseID,
		SampleSHA256:  sha,
		Result:        AIResult{Verdict: "unknown", Confidence: "low", Reason: "initial"},
		Evidence:      []string{"artifacts/static/triage.json"},
		PromptSHA256:  "original-prompt-hash",
		SessionID:     "ses_old",
	}
	if err := writeJSONAtomic(filepath.Join(staticDir, "ai-analysis.json"), baseline); err != nil {
		t.Fatal(err)
	}
	runPaths := []string{"artifacts/ai-python/run/result.json", "artifacts/ai-python/run/provenance.json"}
	for _, name := range runPaths {
		path := filepath.Join(caseDir, name)
		if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte("synthetic"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	manifest := CaseManifest{CaseID: caseID, Samples: []Sample{{
		SHA256: sha,
		AIPythonRuns: []map[string]any{{
			"result_path":     runPaths[0],
			"provenance_path": runPaths[1],
		}},
	}}}
	if err := writeJSONAtomic(filepath.Join(caseDir, "case.json"), manifest); err != nil {
		t.Fatal(err)
	}
	legacy := &Legacy{Root: root}
	response := &sidecarResponse{
		Text:      `{"marlen_action":"update_ai_verdict","verdict":"malicious","confidence":"high","reason":"updated"}`,
		Model:     Model{ID: "new-model", ProviderID: "new-provider", Variant: "high"},
		SessionID: "ses_recovered",
	}
	updated, err := legacy.applyChatVerdictUpdate(caseID, sha, AIResult{Verdict: "malicious", Confidence: "high", Reason: "updated"}, response)
	if err != nil {
		t.Fatal(err)
	}
	if updated.Result.Verdict != "malicious" || updated.Model.ID != "new-model" || updated.SessionID != "ses_recovered" {
		t.Fatalf("update was not applied: %+v", updated)
	}
	if updated.PromptSHA256 != baseline.PromptSHA256 || len(updated.Evidence) != 3 {
		t.Fatalf("provenance was not preserved/extended: %+v", updated)
	}
	if updated.Recovery["previous_verdict"] != "unknown" {
		t.Fatalf("previous verdict was not recorded: %+v", updated.Recovery)
	}
	data, err := os.ReadFile(filepath.Join(staticDir, "ai-analysis.json"))
	if err != nil {
		t.Fatal(err)
	}
	var saved AIAnalysisRecord
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved.RawText != response.Text || len(saved.Evidence) != 3 {
		t.Fatalf("saved record differs: %+v", saved)
	}
}

func TestApplyChatVerdictUpdateRejectsIdentityMismatch(t *testing.T) {
	root := t.TempDir()
	caseID := "CASE-IDENTITY"
	sha := strings.Repeat("b", 64)
	directory := filepath.Join(root, "cases", caseID, "artifacts", "static", sha)
	if err := os.MkdirAll(directory, 0o755); err != nil {
		t.Fatal(err)
	}
	record := AIAnalysisRecord{CaseID: "CASE-OTHER", SampleSHA256: sha}
	if err := writeJSONAtomic(filepath.Join(directory, "ai-analysis.json"), record); err != nil {
		t.Fatal(err)
	}
	legacy := &Legacy{Root: root}
	if _, err := legacy.applyChatVerdictUpdate(caseID, sha, AIResult{}, &sidecarResponse{}); err == nil {
		t.Fatal("expected identity mismatch")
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
