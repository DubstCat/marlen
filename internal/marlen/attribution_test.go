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

func TestAttributionSearchNormalizesProvidersAndDoesNotPersistKey(t *testing.T) {
	var bazaarCalls atomic.Int32
	circl := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if !strings.HasSuffix(request.URL.Path, "/lookup/sha256/"+strings.Repeat("a", 64)) {
			t.Errorf("unexpected CIRCL path: %s", request.URL.Path)
		}
		writer.Header().Set("Content-Type", "application/json")
		_, _ = writer.Write([]byte(`{"FileName":"openssl","FileSize":"123","source":"NSRL","hashlookup:trust":87,"ProductCode":{"ProductName":"OpenSSL","ApplicationType":"Security"}}`))
	}))
	defer circl.Close()
	bazaar := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		bazaarCalls.Add(1)
		if request.Header.Get("Auth-Key") != "secret-key" {
			t.Error("missing abuse.ch key")
		}
		_, _ = writer.Write([]byte(`{"query_status":"ok","data":[{"signature":"TestFamily","file_name":"payload.exe","file_type":"exe","file_size":456,"first_seen":"2024-01-01","tags":["test","pe"]}]}`))
	}))
	defer bazaar.Close()
	threatFox := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		if request.Header.Get("Auth-Key") != "secret-key" {
			t.Error("missing ThreatFox key")
		}
		_, _ = writer.Write([]byte(`{"query_status":"ok","data":[{"ioc":"http://evil.test/path","ioc_type":"url","threat_type":"botnet_cc","malware_printable":"TestFamily","confidence_level":80,"first_seen":"2024-01-01","tags":["test"]}]}`))
	}))
	defer threatFox.Close()
	service := newAttributionService()
	service.circlURL = circl.URL + "/lookup/sha256/"
	service.bazaarURL = bazaar.URL
	service.threatFoxURL = threatFox.URL
	record := service.search(t.Context(), strings.Repeat("a", 64), "secret-key")
	if record.Matches != 3 || len(record.Providers) != 3 {
		t.Fatalf("unexpected providers: %+v", record)
	}
	if record.Providers[0].Product != "OpenSSL" || record.Providers[1].Family != "TestFamily" || record.Providers[2].Family != "TestFamily" {
		t.Fatalf("unexpected normalized results: %+v", record.Providers)
	}
	if len(record.Providers[2].IOCs) != 1 || record.Providers[2].IOCs[0].ValueDefanged != "http[://]evil[.]test/path" {
		t.Fatalf("IOC was not defanged: %+v", record.Providers[2].IOCs)
	}
	encoded, _ := json.Marshal(record)
	if strings.Contains(string(encoded), "secret-key") || strings.Contains(string(encoded), "http://evil.test") {
		t.Fatalf("secret or live IOC leaked into evidence: %s", encoded)
	}
}

func TestAttributionWithoutKeyUsesPublicProviderOnly(t *testing.T) {
	var abuseCalls atomic.Int32
	circl := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { writer.WriteHeader(http.StatusNotFound) }))
	defer circl.Close()
	abuse := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { abuseCalls.Add(1) }))
	defer abuse.Close()
	service := newAttributionService()
	service.circlURL = circl.URL + "/"
	service.bazaarURL = abuse.URL
	service.threatFoxURL = abuse.URL
	record := service.search(t.Context(), strings.Repeat("b", 64), "")
	if record.Matches != 0 || record.Providers[0].Status != "not_found" || record.Providers[1].Status != "requires_key" || record.Providers[2].Status != "requires_key" {
		t.Fatalf("unexpected statuses: %+v", record.Providers)
	}
	if abuseCalls.Load() != 0 {
		t.Fatal("abuse.ch was called without an API key")
	}
}

func TestAttributionClientDoesNotFollowRedirects(t *testing.T) {
	var redirectedCalls atomic.Int32
	redirected := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, _ *http.Request) { redirectedCalls.Add(1) }))
	defer redirected.Close()
	server := httptest.NewServer(http.HandlerFunc(func(writer http.ResponseWriter, request *http.Request) {
		http.Redirect(writer, request, redirected.URL, http.StatusFound)
	}))
	defer server.Close()
	service := newAttributionService()
	_, err := service.getJSON(t.Context(), http.MethodGet, server.URL, nil, nil, &map[string]any{})
	if err == nil || redirectedCalls.Load() != 0 {
		t.Fatalf("redirect was followed or missing error: %v, calls=%d", err, redirectedCalls.Load())
	}
}

func TestAttributionKeyConfig(t *testing.T) {
	root := t.TempDir()
	if err := saveAttributionKey(root, "test-secret"); err != nil {
		t.Fatal(err)
	}
	if got := attributionAuthKey(root); got != "test-secret" {
		t.Fatalf("unexpected key: %q", got)
	}
	data, err := os.ReadFile(attributionConfigPath(root))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "test-secret") {
		t.Fatal("key was not stored in local config")
	}
	if err := saveAttributionKey(root, "bad key"); err == nil {
		t.Fatal("expected invalid key error")
	}
	if err := clearAttributionKey(root); err != nil {
		t.Fatal(err)
	}
	if got := attributionAuthKey(root); got != "" {
		t.Fatalf("key was not cleared: %q", got)
	}
}

func TestPromptIncludesOpenAttributionEvidence(t *testing.T) {
	root := t.TempDir()
	caseID := "CASE-ATTRIBUTION"
	sha := strings.Repeat("c", 64)
	staticDir := filepath.Join(root, "cases", caseID, "artifacts", "static", sha)
	if err := os.MkdirAll(staticDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := map[string]any{"schema_version": 1, "case_id": caseID, "samples": []any{map[string]any{"sha256": sha, "original_name": "sample.bin", "size": 42, "analyses": map[string]any{}}}}
	writeTestJSON(t, filepath.Join(root, "cases", caseID, "case.json"), manifest)
	writeTestJSON(t, filepath.Join(staticDir, "open-attribution.json"), map[string]any{"status": "completed", "providers": []any{map[string]any{"provider": "MalwareBazaar", "family": "TestFamily", "status": "found"}}})
	legacy := &Legacy{Root: root}
	prompt, evidence, err := legacy.buildPrompt(caseID, sha)
	if err != nil {
		t.Fatal(err)
	}
	for _, expected := range []string{"OPEN ATTRIBUTION / OSINT", "TestFamily", "никогда не назначай verdict/family только по внешней базе"} {
		if !strings.Contains(prompt, expected) {
			t.Fatalf("prompt is missing %q", expected)
		}
	}
	if len(evidence) != 1 || evidence[0] != "artifacts/static/"+sha+"/open-attribution.json" {
		t.Fatalf("unexpected evidence: %+v", evidence)
	}
}

func writeTestJSON(t *testing.T, path string, value any) {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}
