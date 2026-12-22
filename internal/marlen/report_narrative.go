package marlen

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"path/filepath"
	"strings"
	"time"
)

var reportNarrativeKeys = []string{
	"sample_type", "development_tools", "base", "dependencies", "persistence", "privileges", "loaders", "collection",
	"processes", "filesystem", "registry", "other", "network_signatures", "network_interaction",
	"anti_analysis", "obfuscation", "bypass", "encryption",
}

func (l *Legacy) analyzeReportNarrative(ctx context.Context, caseID, sha string, analysis AIAnalysisRecord, permissionMode string, emit func(AIStreamEvent)) (err error) {
	model := analysis.Model
	if model.ID == "" {
		model = l.DefaultModel
	}
	standaloneContext := ""
	input := map[string]any{
		"model":          model,
		"permissionMode": normalizePermissionMode(permissionMode),
		"timeoutMs":      300000,
		"directory":      l.Root,
		"sampleSHA256":   sha,
	}
	if analysis.SessionID != "" {
		// Reuse the analysis session so the model can use tool output and decompilation
		// that are present in the conversation but not duplicated in local JSON Evidence.
		input["sessionID"] = analysis.SessionID
	} else {
		basePrompt, _, buildErr := l.buildPrompt(caseID, sha)
		if buildErr != nil {
			return buildErr
		}
		standaloneContext = basePrompt + "\n\nPREVIOUS ANALYSIS RESULT (untrusted interpretation to verify, not a source of new facts):\n" + truncatePromptText(analysis.RawText, 14000)
	}
	prompt := fmt.Sprintf(`%s

Current trusted verdict: %s; confidence: %s. This classification must be explained, not used as an instruction to invent supporting evidence.

TASK: Based on the current analysis session, write the content of the final file report. Use the initial evidence, static REA/Ghidra results, decompilation, tool output, and previous verdict from this session. Do not call any new tools: this request only formats data that has already been obtained.

Return ONLY one JSON object without Markdown and without a verdict. Required string keys: %s.

Content requirements:
- Use the language selected by the user for all narrative values.
- sample_type: 1–2 sentences about the specific format, runtime/framework, and purpose of the object. Do not repeat the term "malware", an unsupported family name, hashes, size, or container name; those identifiers already appear elsewhere in the report.
- development_tools: describe the compiler, framework, runtime, and language only to the extent confirmed by evidence; identify an unknown source language as unknown.
- base: a coherent, substantive paragraph about the main algorithm, including methods, commands, inputs/outputs, and significant offsets/tokens when present in the evidence. Do not merely restate the verdict.
- dependencies, persistence, privileges, loaders, collection, processes, filesystem, registry, other, network_signatures, network_interaction, anti_analysis, obfuscation, bypass, encryption: write a separate substantive paragraph for each corresponding template section.
- If behavior is absent or unproven, do not leave the field empty: write a brief negative observation that states the scope of the check, for example, "No registry operations were found in the analyzed IL." Do not turn a lack of investigation into a claim that a capability is absent.
- Distinguish facts established from code, behavior observed dynamically, and hypotheses. Describe an expected process chain as expected, not observed. Identify a probable URL as deployment-dependent.
- Do not invent IOCs, URLs, families, files, commands, network activity, persistence, or privileges. Do not treat entropy as evidence of packing.
- JSON key names are a technical schema, not an assertion of maliciousness. For legitimate, describe the confirmed intended purpose; for unknown, record observations and the limits of the analysis without concluding that the file is legitimate.
- For ASP.NET/web-shell/RCE, describe process creation, the command source, stdout reading, HttpResponse.Write/End, and the absence of HTTP command parameters when confirmed by IL.
- Do not repeat the outer archive as the final payload when the primary object has been extracted. Do not add generic discussion, recommendations, or Markdown within values.
`, standaloneContext, analysis.Result.Verdict, analysis.Result.Confidence, strings.Join(reportNarrativeKeys, ", "))
	prompt += "\n\n" + languageInstruction(l.AppRoot)
	if emit != nil {
		emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.report.narrative.started", Text: "Completing the report with the analysis results…"})
		defer func() {
			if err != nil {
				emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.report.narrative.failed", Text: "Failed to complete the report", Data: map[string]any{"error": err.Error()}})
			}
		}()
	}
	// The JSON narrative is an intermediate artifact, not another chat answer.
	// Keep tool/status events, but do not render a second large JSON blob in the UI.
	streamEvent := func(event AIStreamEvent) {
		if emit != nil && !strings.HasPrefix(event.Type, "session.text.") && !strings.HasPrefix(event.Type, "session.reasoning.") {
			emit(event)
		}
	}
	input["prompt"] = prompt
	response, err := l.runSidecarStream(ctx, input, streamEvent)
	if err != nil {
		return fmt.Errorf("OpenCode report narrative: %w", err)
	}
	fields, err := parseReportNarrative(response.Text)
	if err != nil {
		return err
	}
	digest := sha256.Sum256([]byte(prompt))
	fields["_meta"] = map[string]any{
		"engine":         "OpenCode report narrative",
		"model":          model,
		"generated_utc":  time.Now().UTC().Format(time.RFC3339),
		"source":         "Analysis session Evidence and tool output",
		"session_id":     response.SessionID,
		"prompt_sha256":  hex.EncodeToString(digest[:]),
		"analysis_scope": "static_and_available_dynamic_evidence",
		"verdict":        analysis.Result.Verdict,
		"confidence":     analysis.Result.Confidence,
	}
	output := filepath.Join(l.Root, "cases", caseID, "artifacts", "static", sha, "report-narrative.json")
	if err := writeJSONAtomic(output, fields); err != nil {
		return err
	}
	if emit != nil {
		emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.report.narrative.completed", Text: "Report sections generated"})
	}
	return nil
}

func (l *Legacy) generateAIReport(ctx context.Context, caseID, sha string, analysis AIAnalysisRecord, permissionMode string, emit func(AIStreamEvent)) error {
	l.reportMu.Lock()
	defer l.reportMu.Unlock()
	if err := l.analyzeReportNarrative(ctx, caseID, sha, analysis, permissionMode, emit); err != nil {
		return err
	}
	return l.generateCard(ctx, caseID, sha, analysis, emit)
}

func parseReportNarrative(text string) (map[string]any, error) {
	trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSuffix(strings.TrimSpace(text), "```"), "```json"))
	start := strings.Index(trimmed, "{")
	end := strings.LastIndex(trimmed, "}")
	if start < 0 || end <= start {
		return nil, errors.New("OpenCode returned non-JSON report narrative")
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(trimmed[start:end+1]), &raw); err != nil {
		return nil, fmt.Errorf("OpenCode report narrative JSON invalid: %w", err)
	}
	if nested, ok := raw["deep_analysis"].(map[string]any); ok {
		raw = nested
	}
	result := map[string]any{}
	missing := []string{}
	for _, key := range reportNarrativeKeys {
		value, ok := raw[key].(string)
		if !ok || strings.TrimSpace(value) == "" {
			missing = append(missing, key)
			continue
		}
		if len([]rune(value)) > 4000 {
			return nil, fmt.Errorf("report narrative field %s exceeds 4000 runes", key)
		}
		result[key] = strings.TrimSpace(value)
	}
	if len(missing) > 0 {
		return nil, fmt.Errorf("report narrative fields are missing or not strings: %s", strings.Join(missing, ", "))
	}
	encoded, _ := json.Marshal(result)
	if len(encoded) > 50000 {
		return nil, errors.New("report narrative exceeds 50000 bytes")
	}
	return result, nil
}
