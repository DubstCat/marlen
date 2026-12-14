package marlen

import (
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeWorkspaceCase(t *testing.T, root, caseID, created, updated string) string {
	t.Helper()
	caseDir := filepath.Join(root, "cases", caseID)
	if err := os.MkdirAll(caseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := CaseManifest{CaseID: caseID, Title: caseID, Status: "open", CreatedUTC: created, UpdatedUTC: updated, Samples: []Sample{}}
	if err := writeJSONAtomic(filepath.Join(caseDir, "case.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return caseDir
}

func caseOrder(records []CaseListRecord) string {
	ids := make([]string, 0, len(records))
	for _, record := range records {
		ids = append(ids, record.CaseID)
	}
	return strings.Join(ids, ",")
}

func TestListCasesOrderDoesNotChangeAfterStatusChange(t *testing.T) {
	root := t.TempDir()
	legacy := &Legacy{Root: root}
	writeWorkspaceCase(t, root, "CASE-OLDER", "2026-01-01T00:00:00Z", "2000-01-01T00:00:00Z")
	writeWorkspaceCase(t, root, "CASE-NEWER", "2026-02-01T00:00:00Z", "2000-01-01T00:00:00Z")
	before := caseOrder(legacy.listCases())
	if before != "CASE-NEWER,CASE-OLDER" {
		t.Fatalf("unexpected initial order: %s", before)
	}
	manifest, err := legacy.loadCase("CASE-OLDER")
	if err != nil {
		t.Fatal(err)
	}
	manifest.Status = "closed"
	if err := legacy.saveCase(manifest); err != nil {
		t.Fatal(err)
	}
	if after := caseOrder(legacy.listCases()); after != before {
		t.Fatalf("status change reordered grid: before=%s after=%s", before, after)
	}
}

func TestListCasesUsesCaseIDAsStableTieBreaker(t *testing.T) {
	root := t.TempDir()
	legacy := &Legacy{Root: root}
	for _, caseID := range []string{"CASE-C", "CASE-A", "CASE-B"} {
		writeWorkspaceCase(t, root, caseID, "2026-01-01T00:00:00Z", "2000-01-01T00:00:00Z")
	}
	if got := caseOrder(legacy.listCases()); got != "CASE-A,CASE-B,CASE-C" {
		t.Fatalf("unstable tie order: %s", got)
	}
}

func TestDeleteCaseMovesWholeCaseToTrashWithoutChangingContents(t *testing.T) {
	root := t.TempDir()
	legacy := &Legacy{Root: root}
	caseDir := writeWorkspaceCase(t, root, "CASE-DELETE", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	original := filepath.Join(caseDir, "samples", "original", "sample.bin")
	if err := os.MkdirAll(filepath.Dir(original), 0o755); err != nil {
		t.Fatal(err)
	}
	content := []byte("synthetic fixture; never executed")
	if err := os.WriteFile(original, content, 0o400); err != nil {
		t.Fatal(err)
	}
	notes := filepath.Join(caseDir, "notes", "notes.md")
	if err := os.MkdirAll(filepath.Dir(notes), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(notes, []byte("manual notes"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := legacy.deleteCase("CASE-DELETE", "wrong"); err == nil {
		t.Fatal("wrong confirmation was accepted")
	}
	if _, err := os.Stat(original); err != nil {
		t.Fatalf("failed confirmation changed case: %v", err)
	}
	trashPath, err := legacy.deleteCase("CASE-DELETE", "CASE-DELETE")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(caseDir); !os.IsNotExist(err) {
		t.Fatalf("active case still exists: %v", err)
	}
	for _, name := range []string{original, notes, filepath.Join(caseDir, "case.json")} {
		relative, err := filepath.Rel(caseDir, name)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(filepath.Join(trashPath, relative)); err != nil {
			t.Fatalf("trash is missing %s: %v", relative, err)
		}
	}
	movedContent, err := os.ReadFile(filepath.Join(trashPath, "samples", "original", "sample.bin"))
	if err != nil {
		t.Fatal(err)
	}
	if string(movedContent) != string(content) {
		t.Fatal("original sample content changed")
	}
	movedNotes, err := os.ReadFile(filepath.Join(trashPath, "notes", "notes.md"))
	if err != nil || string(movedNotes) != "manual notes" {
		t.Fatalf("manual notes changed: %q %v", movedNotes, err)
	}
	if records := legacy.listCases(); len(records) != 0 {
		t.Fatalf("deleted case remained in analysis grid: %+v", records)
	}
}

func TestDeleteCaseRejectsActiveJobAndBadOrigin(t *testing.T) {
	root := t.TempDir()
	legacy := &Legacy{Root: root}
	caseDir := writeWorkspaceCase(t, root, "CASE-ACTIVE", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	manager := NewJobManager(root)
	manager.jobs["active-chat"] = &Job{ID: "active-chat", Action: "chat", CaseID: "CASE-ACTIVE", State: "running"}
	server := &Server{legacy: legacy, jobs: manager}
	request := httptest.NewRequest(http.MethodDelete, "/api/cases/CASE-ACTIVE", strings.NewReader(`{"confirmation":"CASE-ACTIVE"}`))
	err := server.deleteCase(httptest.NewRecorder(), request, "CASE-ACTIVE")
	if apiError, ok := err.(*APIError); !ok || apiError.Status != 409 {
		t.Fatalf("active chat did not block deletion: %#v", err)
	}
	if _, err := os.Stat(caseDir); err != nil {
		t.Fatalf("blocked deletion removed case: %v", err)
	}

	server.host = "127.0.0.1"
	server.port = 8765
	server.token = "test-token"
	request = httptest.NewRequest(http.MethodDelete, "http://127.0.0.1:8765/api/cases/CASE-ACTIVE", strings.NewReader(`{"confirmation":"CASE-ACTIVE"}`))
	request.Header.Set("X-Malre-Token", "test-token")
	request.Header.Set("Origin", "http://evil.example")
	recorder := httptest.NewRecorder()
	server.handleAPI(recorder, request)
	if recorder.Code != 403 {
		t.Fatalf("bad Origin was accepted: %d %s", recorder.Code, recorder.Body.String())
	}
}

func TestDeleteCaseAPIReturnsTrashPath(t *testing.T) {
	root := t.TempDir()
	legacy := &Legacy{Root: root}
	writeWorkspaceCase(t, root, "CASE-API-DELETE", "2026-01-01T00:00:00Z", "2026-01-01T00:00:00Z")
	manager := NewJobManager(root)
	server := &Server{legacy: legacy, jobs: manager}
	recorder := httptest.NewRecorder()
	request := httptest.NewRequest(http.MethodDelete, "/api/cases/CASE-API-DELETE", strings.NewReader(`{"confirmation":"CASE-API-DELETE"}`))
	if err := server.deleteCase(recorder, request, "CASE-API-DELETE"); err != nil {
		t.Fatal(err)
	}
	if recorder.Code != 200 {
		t.Fatalf("unexpected status: %d", recorder.Code)
	}
	var response map[string]any
	if err := json.Unmarshal(recorder.Body.Bytes(), &response); err != nil {
		t.Fatal(err)
	}
	if response["deleted"] != true || !strings.HasPrefix(response["trash_path"].(string), "quarantine/deleted-cases/CASE-API-DELETE-") {
		t.Fatalf("unexpected response: %+v", response)
	}
}
