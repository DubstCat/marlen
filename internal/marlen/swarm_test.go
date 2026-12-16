package marlen

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func TestParseSwarmPlanValidation(t *testing.T) {
	valid := `{"tasks":[{"id":"network","title":"Network","instructions":"Inspect C2 evidence"}]}`
	tasks, err := parseSwarmPlan("```json\n" + valid + "\n```")
	if err != nil || len(tasks) != 1 || tasks[0].ID != "network" {
		t.Fatalf("valid plan rejected: %+v %v", tasks, err)
	}
	for _, input := range []string{
		"not json",
		`{"tasks":[]}`,
		`{"tasks":[{"id":"bad id","title":"x","instructions":"y"}]}`,
		`{"tasks":[{"id":"x","title":"","instructions":"y"}]}`,
		`{"tasks":[{"id":"x","title":"x","instructions":"y"},{"id":"x","title":"x","instructions":"y"}]}`,
	} {
		if _, err := parseSwarmPlan(input); err == nil {
			t.Fatalf("invalid plan accepted: %q", input)
		}
	}
}

func swarmTestLegacy(t *testing.T, runner func(context.Context, any, func(AIStreamEvent)) (*sidecarResponse, error)) *Legacy {
	t.Helper()
	root := t.TempDir()
	caseID := "CASE-SWARM"
	sha := strings.Repeat("c", 64)
	caseDir := filepath.Join(root, "cases", caseID)
	if err := os.MkdirAll(caseDir, 0o755); err != nil {
		t.Fatal(err)
	}
	manifest := CaseManifest{CaseID: caseID, Samples: []Sample{{
		SHA256: sha, OriginalName: "synthetic.bin", Size: 42, Analyses: map[string]any{},
	}}}
	if err := writeJSONAtomic(filepath.Join(caseDir, "case.json"), manifest); err != nil {
		t.Fatal(err)
	}
	return &Legacy{Root: root, sidecarStream: runner}
}

func TestAnalyzeSwarmCoordinatesWorkersAndPersistsProvenance(t *testing.T) {
	sha := strings.Repeat("c", 64)
	coordinator := Model{ID: "strong", ProviderID: "coordinator", Variant: "high"}
	worker := Model{ID: "free-worker", ProviderID: "free"}
	var mu sync.Mutex
	calls := []string{}
	workerSessions := 0
	legacy := swarmTestLegacy(t, func(_ context.Context, raw any, _ func(AIStreamEvent)) (*sidecarResponse, error) {
		input := raw.(map[string]any)
		mu.Lock()
		defer mu.Unlock()
		role, _ := input["analysisRole"].(string)
		sessionID, _ := input["sessionID"].(string)
		switch {
		case role == "worker":
			workerSessions++
			if input["parentSessionID"] != "ses_coordinator" {
				t.Errorf("worker parent is not coordinator: %+v", input)
			}
			return &sidecarResponse{Text: "Observations: synthetic worker result", SessionID: "ses_worker_" + string(rune('a'+workerSessions-1)), Usage: map[string]any{"input": float64(100)}}, nil
		case sessionID == "ses_coordinator":
			return &sidecarResponse{
				Text:      `{"marlen_action":"update_ai_verdict","verdict":"unknown","confidence":"low","reason":"Synthetic coordinator review","limitations":[]}`,
				SessionID: sessionID,
				Usage:     map[string]any{"input": float64(200)},
			}, nil
		default:
			calls = append(calls, "planning")
			return &sidecarResponse{
				Text:      `{"tasks":[{"id":"network","title":"Network","instructions":"Inspect network evidence"},{"id":"code","title":"Code","instructions":"Inspect code evidence"}]}`,
				SessionID: "ses_coordinator",
				Usage:     map[string]any{"input": float64(300)},
			}, nil
		}
	})
	record, err := legacy.analyzeSwarm(context.Background(), "CASE-SWARM", sha, coordinator, worker, "always", nil)
	if err != nil {
		t.Fatal(err)
	}
	if record.Result.Verdict != "unknown" || record.SessionID != "ses_coordinator" {
		t.Fatalf("unexpected coordinator result: %+v", record)
	}
	if record.Swarm == nil || record.Swarm.WorkerModel.ID != "free-worker" || len(record.Swarm.Tasks) != 2 || len(record.Swarm.WorkerSessions) != 2 {
		t.Fatalf("swarm provenance missing: %+v", record.Swarm)
	}
	if len(calls) != 1 || workerSessions != 2 {
		t.Fatalf("unexpected calls: planning=%v workers=%d", calls, workerSessions)
	}
	if record.Swarm.TokenUsage["coordinator_review"] == nil || record.Swarm.TokenUsage["workers"] == nil {
		t.Fatalf("token usage missing: %+v", record.Swarm.TokenUsage)
	}
	if _, err := os.Stat(filepath.Join(legacy.Root, "cases", "CASE-SWARM", "artifacts", "static", sha, "ai-analysis.json")); err != nil {
		t.Fatal(err)
	}
}

func TestAnalyzeSwarmDoesNotHideWorkerFailure(t *testing.T) {
	sha := strings.Repeat("c", 64)
	legacy := swarmTestLegacy(t, func(_ context.Context, raw any, _ func(AIStreamEvent)) (*sidecarResponse, error) {
		input := raw.(map[string]any)
		if input["analysisRole"] == "worker" {
			return nil, os.ErrPermission
		}
		return &sidecarResponse{Text: `{"tasks":[{"id":"network","title":"Network","instructions":"Inspect network"}]}`, SessionID: "ses_coordinator"}, nil
	})
	_, err := legacy.analyzeSwarm(context.Background(), "CASE-SWARM", sha, Model{ID: "strong", ProviderID: "test"}, Model{ID: "free", ProviderID: "test"}, "always", nil)
	if err == nil || !strings.Contains(err.Error(), "worker network") {
		t.Fatalf("worker failure was hidden: %v", err)
	}
	if _, statErr := os.Stat(filepath.Join(legacy.Root, "cases", "CASE-SWARM", "artifacts", "static", sha, "ai-analysis.json")); !os.IsNotExist(statErr) {
		t.Fatalf("failed swarm wrote an analysis record: %v", statErr)
	}
}
