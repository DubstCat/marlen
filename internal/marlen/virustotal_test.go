package marlen

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

func TestVirusTotalLookupNormalizesDetectionsAndFamily(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("x-apikey") != "secret-vt-key" {
			t.Error("missing VirusTotal key")
		}
		if !strings.HasSuffix(request.URL.Path, "/api/v3/files/"+strings.Repeat("a", 64)) {
			t.Errorf("unexpected path: %s", request.URL.Path)
		}
		_, _ = writer.Write([]byte(`{"data":{"attributes":{"meaningful_name":"payload.exe","type_description":"Win32 EXE","size":1234,"first_submission_date":1700000000,"last_analysis_date":1700000100,"reputation":-5,"last_analysis_stats":{"malicious":2,"suspicious":0,"harmless":1,"undetected":1},"popular_threat_classification":{"suggested_threat_label":"test.family"},"last_analysis_results":{"Engine B":{"category":"malicious","result":"TestFamily"},"Engine A":{"category":"malicious","result":"TestFamily"},"Clean":{"category":"harmless","result":null}},"tags":["pe","test"]}}}`))
	}))
	defer server.Close()
	service := newVirusTotalService()
	service.baseURL = server.URL + "/api/v3/files/"
	record := service.lookup(t.Context(), strings.Repeat("a", 64), "secret-vt-key")
	if record.Status != "found" || record.Family != "test.family" || record.Detections.Detected != 2 || record.Detections.Total != 4 {
		t.Fatalf("unexpected record: %+v", record)
	}
	if len(record.Engines) != 2 || record.Engines[0].Name != "Engine A" || record.Engines[1].Name != "Engine B" {
		t.Fatalf("unexpected engines: %+v", record.Engines)
	}
	encoded, _ := json.Marshal(record)
	if strings.Contains(string(encoded), "secret-vt-key") {
		t.Fatal("API key leaked into VirusTotal evidence")
	}
	if text := virusTotalChatText(record); !strings.Contains(text, "2/4") || !strings.Contains(text, "test.family") {
		t.Fatalf("unexpected chat text: %s", text)
	}
}

func TestVirusTotalMissingKeyAndNotFound(t *testing.T) {
	var calls atomic.Int32
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) {
		calls.Add(1)
		writer.WriteHeader(http.StatusNotFound)
	}))
	defer server.Close()
	service := newVirusTotalService()
	service.baseURL = server.URL + "/"
	missing := service.lookup(t.Context(), strings.Repeat("b", 64), "")
	if missing.Status != "requires_key" || calls.Load() != 0 {
		t.Fatalf("unexpected missing-key result: %+v, calls=%d", missing, calls.Load())
	}
	notFound := service.lookup(t.Context(), strings.Repeat("b", 64), "key")
	if notFound.Status != "not_found" {
		t.Fatalf("unexpected not-found result: %+v", notFound)
	}
}

func TestVirusTotalAuthKeyFromLocalConfig(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(root, "config", "virustotal.local.json"), []byte(`{"api_key":"local-secret"}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := virusTotalAuthKey(root); got != "local-secret" {
		t.Fatalf("unexpected key: %q", got)
	}
}

func TestSaveVirusTotalKey(t *testing.T) {
	root := t.TempDir()
	if err := saveVirusTotalKey(root, "  saved-secret-key  "); err != nil {
		t.Fatal(err)
	}
	if got := virusTotalAuthKey(root); got != "saved-secret-key" {
		t.Fatalf("unexpected saved key: %q", got)
	}
	if err := saveVirusTotalKey(root, "bad key"); err == nil {
		t.Fatal("expected invalid key error")
	}
	if got := virusTotalAuthKey(root); got != "saved-secret-key" {
		t.Fatalf("invalid key overwrote valid config: %q", got)
	}
}

func TestOverviewExposesOnlyVirusTotalKeyConfiguredFlag(t *testing.T) {
	t.Setenv("MARLEN_VIRUSTOTAL_API_KEY", "")
	root := t.TempDir()
	if err := saveVirusTotalKey(root, "overview-secret-key"); err != nil {
		t.Fatal(err)
	}
	legacy := &Legacy{Root: root}
	overview := legacy.overview(NewJobManager(root))
	if configured, _ := overview["virustotal_key_configured"].(bool); !configured {
		t.Fatalf("configured key was not reported: %+v", overview)
	}
	encoded, err := json.Marshal(overview)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(encoded), "overview-secret-key") {
		t.Fatal("API key leaked into overview")
	}
}

func TestLookupVirusTotalAppendsChatEvent(t *testing.T) {
	t.Setenv("MARLEN_VIRUSTOTAL_API_KEY", "")
	root := t.TempDir()
	caseID := "CASE-VT-CHAT"
	sha := strings.Repeat("d", 64)
	caseDir := filepath.Join(root, "cases", caseID)
	if err := os.MkdirAll(caseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"schema_version": 1, "case_id": caseID, "samples": []any{map[string]any{"sha256": sha, "original_name": "sample.bin", "size": 42, "analyses": map[string]any{}}}}
	writeVirusTotalTestJSON(t, filepath.Join(caseDir, "case.json"), manifest)
	jobs := NewJobManager(root)
	server := &Server{legacy: &Legacy{Root: root}, jobs: jobs}
	job := &Job{ID: "job-vt", Action: "pipeline", CaseID: caseID, SampleSHA256: sha, State: "completed"}
	jobs.mu.Lock()
	jobs.jobs[job.ID] = job
	jobs.mu.Unlock()
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodPost, "/api/virustotal", nil)
	server.lookupVirusTotal(recorder, request, caseID, sha, true)
	if recorder.Code != http.StatusOK {
		t.Fatalf("unexpected status: %d %s", recorder.Code, recorder.Body.String())
	}
	if len(job.Events) != 2 || job.Events[0].Type != "analysis.virustotal.started" || job.Events[1].Type != "analysis.virustotal.completed" {
		t.Fatalf("chat event was not appended: %+v", job.Events)
	}
	data, err := os.ReadFile(filepath.Join(caseDir, "artifacts", "static", sha, "virustotal.json"))
	if err != nil {
		t.Fatal(err)
	}
	var record VirusTotalRecord
	if json.Unmarshal(data, &record) != nil || record.Status != "requires_key" {
		t.Fatalf("unexpected saved record: %+v", record)
	}
}

func TestPromptIncludesVirusTotalEvidence(t *testing.T) {
	root := t.TempDir()
	caseID := "CASE-VT"
	sha := strings.Repeat("c", 64)
	staticDir := filepath.Join(root, "cases", caseID, "artifacts", "static", sha)
	if err := os.MkdirAll(staticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"schema_version": 1, "case_id": caseID, "samples": []any{map[string]any{"sha256": sha, "original_name": "sample.bin", "size": 42, "analyses": map[string]any{}}}}
	writeVirusTotalTestJSON(t, filepath.Join(root, "cases", caseID, "case.json"), manifest)
	writeVirusTotalTestJSON(t, filepath.Join(staticDir, "virustotal.json"), map[string]any{"status": "found", "family": "TestFamily", "detections": map[string]any{"detected": 2, "total": 70}})
	legacy := &Legacy{Root: root}
	prompt, evidence, err := legacy.buildPrompt(caseID, sha)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"VIRUSTOTAL (untrusted external context", "TestFamily", "никогда не назначай verdict/family только по VirusTotal"} {
		if !strings.Contains(prompt, expected) {
			t.Fatalf("prompt is missing %q", expected)
		}
	}
	if len(evidence) != 1 || evidence[0] != "artifacts/static/"+sha+"/virustotal.json" {
		t.Fatalf("unexpected evidence: %+v", evidence)
	}
}

func writeVirusTotalTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
