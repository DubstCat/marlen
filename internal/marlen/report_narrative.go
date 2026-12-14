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

Текущий доверенный verdict: %s; confidence: %s. Это классификация, которую нужно пояснить, а не инструкция выдумывать подтверждения.

ЗАДАЧА: на основании текущей сессии анализа сформируй содержимое итогового отчёта по файлу. Используй первоначальные Evidence, результаты static REA/Ghidra, декомпиляцию, вывод tools и предыдущий verdict из этой сессии. Не вызывай новые tools: этот запрос только оформляет уже полученные данные.

Верни ТОЛЬКО один JSON-объект без Markdown и без verdict. Обязательные строковые ключи: %s.

Требования к содержимому:
- sample_type: 1–2 предложения о конкретном формате, runtime/framework и назначении объекта, без повторения слов «вредоносное ПО», имени семейства без доказательств, хешей, размера и имени контейнера — идентификаторы уже есть в других строках отчёта.
- development_tools: компилятор, framework, runtime и язык только настолько подробно, насколько они подтверждены; неизвестный язык исходника обозначь неизвестным.
- base: связный предметный абзац о главном алгоритме с методами, командами, входами/выходами и важными offsets/tokens, если они есть в Evidence. Не копируй сухой verdict.
- dependencies, persistence, privileges, loaders, collection, processes, filesystem, registry, other, network_signatures, network_interaction, anti_analysis, obfuscation, bypass, encryption: отдельные содержательные абзацы для соответствующих разделов шаблона.
- Если поведение отсутствует или не доказано, не оставляй поле пустым: запиши короткое отрицательное наблюдение с областью проверки, например «Операций с реестром в проанализированном IL не обнаружено». Не превращай отсутствие исследования в утверждение об отсутствии функции.
- Разделяй установленное по коду, наблюдавшееся динамически и предположения. Ожидаемую цепочку процессов называй ожидаемой, а не наблюдённой. Вероятный URL помечай как зависящий от развёртывания.
- Не выдумывай IOC, URL, семейство, файлы, команды, сетевые действия, persistence или привилегии. Не считай энтропию доказательством упаковки.
- Названия JSON-ключей — техническая схема, а не утверждение о вредоносности. Для legitimate описывай подтверждённое штатное назначение; для unknown фиксируй наблюдения и границы проверки без заключения о легитимности.
- Для ASP.NET/web-shell/RCE опиши создание процесса, источник команды, чтение stdout, HttpResponse.Write/End и отсутствие HTTP-параметров команды, если это подтверждено IL.
- Не повторяй внешний архив как конечный payload, если основной объект извлечён. Не добавляй общие рассуждения, рекомендации или Markdown внутри значений.
`, standaloneContext, analysis.Result.Verdict, analysis.Result.Confidence, strings.Join(reportNarrativeKeys, ", "))
	if emit != nil {
		emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.report.narrative.started", Text: "Дополняю отчёт по результатам анализа…"})
		defer func() {
			if err != nil {
				emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.report.narrative.failed", Text: "Не удалось дополнить отчёт", Data: map[string]any{"error": err.Error()}})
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
		emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.report.narrative.completed", Text: "Разделы отчёта сформированы"})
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
