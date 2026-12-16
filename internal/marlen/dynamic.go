package marlen

import (
	"bufio"
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

type dynamicProgressEnvelope struct {
	Type    string          `json:"type"`
	Stage   string          `json:"stage"`
	Status  string          `json:"status"`
	Message string          `json:"message"`
	Data    map[string]any  `json:"data"`
	Result  json.RawMessage `json:"result"`
}

func dynamicProgressEvent(envelope dynamicProgressEnvelope) (AIStreamEvent, bool) {
	validStages := map[string]bool{"validation": true, "connection": true, "upload": true, "execute": true, "download": true, "cleanup": true, "card": true}
	if envelope.Type != "progress" || !validStages[envelope.Stage] || (envelope.Status != "started" && envelope.Status != "completed") || strings.TrimSpace(envelope.Message) == "" {
		return AIStreamEvent{}, false
	}
	return AIStreamEvent{
		Time: time.Now().UTC().Format(time.RFC3339),
		Type: "analysis.dynamic." + envelope.Stage + "." + envelope.Status,
		Text: envelope.Message,
		Data: envelope.Data,
	}, true
}

func (l *Legacy) runPythonDynamic(ctx context.Context, caseID, sha, runtime string, timeout int, analyst string, emit func(AIStreamEvent)) (map[string]any, error) {
	args := []string{filepath.Join(l.AppRoot, "harness.py"), "--root", l.Root, "dynamic-remnux", caseID, sha, "--execute-in-remnux", "--runtime", runtime, "--timeout", strconv.Itoa(timeout), "--analyst", analyst, "--progress-json"}
	command := exec.CommandContext(ctx, l.Python, args...)
	command.Dir = l.Root
	command.Env = append(os.Environ(), "PYTHONIOENCODING=utf-8", "PYTHONUTF8=1", "MARLEN_APP_ROOT="+l.AppRoot, "MARLEN_WORKSPACE="+l.Root)
	var stderr bytes.Buffer
	command.Stderr = &stderr
	stdout, err := command.StdoutPipe()
	if err != nil {
		return nil, err
	}
	if err := command.Start(); err != nil {
		return nil, err
	}
	var result map[string]any
	var unexpected strings.Builder
	scanner := bufio.NewScanner(stdout)
	scanner.Buffer(make([]byte, 65536), 16*1024*1024)
	for scanner.Scan() {
		var envelope dynamicProgressEnvelope
		if json.Unmarshal(scanner.Bytes(), &envelope) != nil {
			if unexpected.Len() < 5000 {
				unexpected.Write(scanner.Bytes())
				unexpected.WriteByte('\n')
			}
			continue
		}
		if event, ok := dynamicProgressEvent(envelope); ok {
			if emit != nil {
				emit(event)
			}
			continue
		}
		if envelope.Type == "result" && len(envelope.Result) > 0 {
			if json.Unmarshal(envelope.Result, &result) != nil {
				_ = command.Process.Kill()
				_ = command.Wait()
				return nil, errors.New("dynamic-remnux returned invalid result JSON")
			}
		}
	}
	if err := scanner.Err(); err != nil {
		_ = command.Process.Kill()
		_ = command.Wait()
		return nil, err
	}
	waitErr := command.Wait()
	if waitErr != nil {
		message := strings.TrimSpace(stderr.String() + "\n" + unexpected.String())
		if len(message) > 5000 {
			message = message[:5000]
		}
		return result, fmt.Errorf("python dynamic-remnux: %w\n%s", waitErr, message)
	}
	if result == nil {
		return nil, fmt.Errorf("dynamic-remnux exited without a result: %s", strings.TrimSpace(stderr.String()))
	}
	return result, nil
}

func dynamicRunSummary(result map[string]any) map[string]any {
	run, _ := result["run"].(map[string]any)
	if run == nil {
		return nil
	}
	summary := map[string]any{}
	for _, key := range []string{"run_id", "backend", "runtime", "status", "returncode", "sample_executed", "execution_attempted", "file_type", "error", "started_utc", "finished_utc", "remote_cleanup", "controller_returncode", "local_result_path"} {
		if value, exists := run[key]; exists {
			summary[key] = value
		}
	}
	if isolation, ok := run["isolation"].(map[string]any); ok {
		selected := map[string]any{}
		for _, key := range []string{"status", "persistent_service", "outbound_probe", "chain"} {
			if value, exists := isolation[key]; exists {
				selected[key] = value
			}
		}
		summary["isolation"] = selected
	}
	if execution, ok := run["execution"].(map[string]any); ok {
		selected := map[string]any{}
		for _, key := range []string{"sandbox_user", "timeout_seconds", "no_new_privileges", "environment"} {
			if value, exists := execution[key]; exists {
				selected[key] = value
			}
		}
		summary["execution"] = selected
	}
	if emulation, ok := run["emulation"].(map[string]any); ok {
		selected := map[string]any{}
		for _, key := range []string{"report_present", "parse_error", "entry_point_count", "api_call_count"} {
			if value, exists := emulation[key]; exists {
				selected[key] = value
			}
		}
		if names, ok := emulation["api_names_first_100"].([]any); ok {
			if len(names) > 20 {
				names = names[:20]
			}
			selected["api_names"] = names
		}
		summary["emulation"] = selected
	}
	if budget, ok := run["download_budget"].(map[string]any); ok {
		summary["download_budget"] = budget
	}
	if skipped, ok := run["download_skipped"].([]any); ok {
		summary["skipped_count"] = len(skipped)
	}
	if limitations, ok := run["limitations"].([]any); ok {
		if len(limitations) > 5 {
			limitations = limitations[:5]
		}
		summary["limitations"] = limitations
	}
	artifacts := []any{}
	if records, ok := run["artifacts"].([]any); ok {
		for index, raw := range records {
			if index >= 40 {
				break
			}
			record, _ := raw.(map[string]any)
			selected := map[string]any{}
			for _, key := range []string{"name", "path", "kind", "size", "sha256", "downloaded"} {
				if value, exists := record[key]; exists {
					selected[key] = value
				}
			}
			if selected["name"] != nil {
				artifacts = append(artifacts, selected)
			}
		}
	}
	summary["artifacts"] = artifacts
	return summary
}
