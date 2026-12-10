package marlen

import (
	"encoding/json"
	"strings"
	"testing"
)

func TestDynamicProgressEventValidation(t *testing.T) {
	event, ok := dynamicProgressEvent(dynamicProgressEnvelope{Type: "progress", Stage: "execute", Status: "started", Message: "Runner started", Data: map[string]any{"run_id": "RUN-1"}})
	if !ok || event.Type != "analysis.dynamic.execute.started" || event.Data["run_id"] != "RUN-1" {
		t.Fatalf("unexpected progress event: %+v, ok=%v", event, ok)
	}
	for _, envelope := range []dynamicProgressEnvelope{
		{Type: "progress", Stage: "unknown", Status: "started", Message: "bad"},
		{Type: "progress", Stage: "execute", Status: "failed", Message: "bad"},
		{Type: "result", Stage: "execute", Status: "started", Message: "bad"},
		{Type: "progress", Stage: "execute", Status: "started", Message: " "},
	} {
		if _, ok := dynamicProgressEvent(envelope); ok {
			t.Fatalf("invalid progress was accepted: %+v", envelope)
		}
	}
}

func TestDynamicRunSummarySelectsUsefulEvidence(t *testing.T) {
	names := make([]any, 100)
	for index := range names {
		names[index] = "API"
	}
	result := map[string]any{"run": map[string]any{
		"run_id": "RUN-1", "runtime": "speakeasy", "status": "completed", "returncode": 0,
		"sample_executed": true, "execution_attempted": true, "remote_cleanup": true,
		"isolation":       map[string]any{"status": "enforced", "secret": "omit"},
		"execution":       map[string]any{"sandbox_user": "malre-sandbox", "timeout_seconds": 60, "host_side_command": []string{"omit"}},
		"emulation":       map[string]any{"report_present": true, "entry_point_count": 1, "api_call_count": 100, "api_names_first_100": names},
		"download_budget": map[string]any{"downloaded_bytes": 1234}, "download_skipped": []any{map[string]any{"name": "large"}},
		"artifacts": []any{map[string]any{"name": "network.pcap", "path": "artifacts/dynamic/sample/RUN-1/network.pcap", "size": 1234, "kind": "pcap", "internal": "omit"}},
	}}
	summary := dynamicRunSummary(result)
	encoded := jsonString(t, summary)
	for _, expected := range []string{"RUN-1", "enforced", "malre-sandbox", "network.pcap", "api_call_count"} {
		if !strings.Contains(encoded, expected) {
			t.Fatalf("summary misses %q: %s", expected, encoded)
		}
	}
	for _, forbidden := range []string{"host_side_command", "secret", "internal"} {
		if strings.Contains(encoded, forbidden) {
			t.Fatalf("summary contains unselected field %q: %s", forbidden, encoded)
		}
	}
	emulation := summary["emulation"].(map[string]any)
	if len(emulation["api_names"].([]any)) != 20 {
		t.Fatalf("API names were not bounded: %d", len(emulation["api_names"].([]any)))
	}
}

func jsonString(t *testing.T, value any) string {
	t.Helper()
	data, err := json.Marshal(value)
	if err != nil {
		t.Fatal(err)
	}
	return string(data)
}
