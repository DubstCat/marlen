package marlen

import (
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

const virusTotalMaxResponseBytes = 1024 * 1024

type VirusTotalDetections struct {
	Malicious  int `json:"malicious"`
	Suspicious int `json:"suspicious"`
	Harmless   int `json:"harmless"`
	Undetected int `json:"undetected"`
	Detected   int `json:"detected"`
	Total      int `json:"total"`
}

type VirusTotalEngine struct {
	Name     string `json:"name"`
	Category string `json:"category,omitempty"`
	Result   string `json:"result,omitempty"`
}

type VirusTotalRecord struct {
	SchemaVersion      int                  `json:"schema_version"`
	CreatedUTC         string               `json:"created_utc"`
	SampleSHA256       string               `json:"sample_sha256"`
	Status             string               `json:"status"`
	Family             string               `json:"family,omitempty"`
	FileName           string               `json:"file_name,omitempty"`
	FileType           string               `json:"file_type,omitempty"`
	FileSize           int64                `json:"file_size,omitempty"`
	FirstSubmissionUTC string               `json:"first_submission_utc,omitempty"`
	LastAnalysisUTC    string               `json:"last_analysis_utc,omitempty"`
	Reputation         *int64               `json:"reputation,omitempty"`
	Detections         VirusTotalDetections `json:"detections"`
	Tags               []string             `json:"tags,omitempty"`
	Engines            []VirusTotalEngine   `json:"engines,omitempty"`
	SampleUploaded     bool                 `json:"sample_uploaded"`
	TrustModel         string               `json:"trust_model"`
	Error              string               `json:"error,omitempty"`
}

type virusTotalService struct {
	client  *http.Client
	baseURL string
}

func newVirusTotalService() *virusTotalService {
	return &virusTotalService{client: &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }}, baseURL: "https://www.virustotal.com/api/v3/files/"}
}

func virusTotalText(value any, maximum int) string {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "<nil>" {
		return ""
	}
	text = strings.Join(strings.Fields(text), " ")
	if len([]rune(text)) > maximum {
		return string([]rune(text)[:maximum]) + "…"
	}
	return text
}

func virusTotalInt(value any) int {
	switch typed := value.(type) {
	case float64:
		return int(typed)
	case int:
		return typed
	default:
		return 0
	}
}

func virusTotalUnixUTC(value any) string {
	seconds := int64(virusTotalInt(value))
	if seconds == 0 {
		return ""
	}
	return time.Unix(seconds, 0).UTC().Format(time.RFC3339)
}

func virusTotalTags(value any) []string {
	items, _ := value.([]any)
	result := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		tag := virusTotalText(item, 100)
		if tag != "" && !seen[tag] && len(result) < 20 {
			seen[tag] = true
			result = append(result, tag)
		}
	}
	return result
}

func (s *virusTotalService) lookup(ctx context.Context, sha, apiKey string) VirusTotalRecord {
	record := VirusTotalRecord{SchemaVersion: 1, CreatedUTC: time.Now().UTC().Format(time.RFC3339), SampleSHA256: sha, SampleUploaded: false, TrustModel: "external_untrusted_context_requires_local_evidence_corroboration"}
	if apiKey == "" {
		record.Status = "requires_key"
		record.Error = "Set MARLEN_VIRUSTOTAL_API_KEY or configure config/virustotal.local.json"
		return record
	}
	request, err := http.NewRequestWithContext(ctx, http.MethodGet, s.baseURL+url.PathEscape(sha), nil)
	if err != nil {
		record.Status = "error"
		record.Error = virusTotalText(err, 240)
		return record
	}
	request.Header.Set("x-apikey", apiKey)
	request.Header.Set("Accept", "application/json")
	response, err := s.client.Do(request)
	if err != nil {
		record.Status = "error"
		record.Error = virusTotalText(err, 240)
		return record
	}
	defer response.Body.Close()
	body, err := io.ReadAll(io.LimitReader(response.Body, virusTotalMaxResponseBytes+1))
	if err != nil {
		record.Status = "error"
		record.Error = virusTotalText(err, 240)
		return record
	}
	if len(body) > virusTotalMaxResponseBytes {
		record.Status = "error"
		record.Error = "VirusTotal response exceeds 1 MiB"
		return record
	}
	if response.StatusCode == http.StatusNotFound {
		record.Status = "not_found"
		return record
	}
	if response.StatusCode == http.StatusUnauthorized || response.StatusCode == http.StatusForbidden {
		record.Status = "requires_key"
		record.Error = "VirusTotal API key rejected"
		return record
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		record.Status = "error"
		record.Error = fmt.Sprintf("VirusTotal HTTP %d", response.StatusCode)
		return record
	}
	var payload struct {
		Data struct {
			Attributes map[string]any `json:"attributes"`
		} `json:"data"`
	}
	if json.Unmarshal(body, &payload) != nil || len(payload.Data.Attributes) == 0 {
		record.Status = "error"
		record.Error = "VirusTotal returned invalid JSON"
		return record
	}
	attributes := payload.Data.Attributes
	record.Status = "found"
	record.FileName = virusTotalText(attributes["meaningful_name"], 300)
	if record.FileName == "" {
		if names, ok := attributes["names"].([]any); ok && len(names) > 0 {
			record.FileName = virusTotalText(names[0], 300)
		}
	}
	record.FileType = virusTotalText(attributes["type_description"], 180)
	record.FileSize = int64(virusTotalInt(attributes["size"]))
	record.FirstSubmissionUTC = virusTotalUnixUTC(attributes["first_submission_date"])
	record.LastAnalysisUTC = virusTotalUnixUTC(attributes["last_analysis_date"])
	if reputation, ok := attributes["reputation"].(float64); ok {
		value := int64(reputation)
		record.Reputation = &value
	}
	record.Tags = virusTotalTags(attributes["tags"])
	if stats, ok := attributes["last_analysis_stats"].(map[string]any); ok {
		record.Detections.Malicious = virusTotalInt(stats["malicious"])
		record.Detections.Suspicious = virusTotalInt(stats["suspicious"])
		record.Detections.Harmless = virusTotalInt(stats["harmless"])
		record.Detections.Undetected = virusTotalInt(stats["undetected"])
		for _, name := range []string{"malicious", "suspicious", "harmless", "undetected", "timeout", "failure", "confirmed-timeout", "type-unsupported"} {
			record.Detections.Total += virusTotalInt(stats[name])
		}
		record.Detections.Detected = record.Detections.Malicious + record.Detections.Suspicious
	}
	if classification, ok := attributes["popular_threat_classification"].(map[string]any); ok {
		record.Family = virusTotalText(classification["suggested_threat_label"], 200)
	}
	frequency := map[string]int{}
	if results, ok := attributes["last_analysis_results"].(map[string]any); ok {
		for name, raw := range results {
			engine, _ := raw.(map[string]any)
			category := virusTotalText(engine["category"], 60)
			if category != "malicious" && category != "suspicious" {
				continue
			}
			result := virusTotalText(engine["result"], 160)
			if result != "" {
				frequency[result]++
			}
			record.Engines = append(record.Engines, VirusTotalEngine{Name: virusTotalText(name, 100), Category: category, Result: result})
		}
	}
	sort.Slice(record.Engines, func(i, j int) bool { return record.Engines[i].Name < record.Engines[j].Name })
	if len(record.Engines) > 20 {
		record.Engines = record.Engines[:20]
	}
	if record.Family == "" && len(frequency) > 0 {
		type candidate struct {
			name  string
			count int
		}
		candidates := []candidate{}
		for name, count := range frequency {
			candidates = append(candidates, candidate{name, count})
		}
		sort.Slice(candidates, func(i, j int) bool {
			if candidates[i].count == candidates[j].count {
				return candidates[i].name < candidates[j].name
			}
			return candidates[i].count > candidates[j].count
		})
		record.Family = candidates[0].name
	}
	return record
}

func virusTotalAuthKey(root string) string {
	if key := strings.TrimSpace(os.Getenv("MARLEN_VIRUSTOTAL_API_KEY")); key != "" {
		return key
	}
	data, err := os.ReadFile(filepath.Join(root, "config", "virustotal.local.json"))
	if err != nil {
		return ""
	}
	var config struct {
		APIKey string `json:"api_key"`
	}
	if json.Unmarshal(data, &config) != nil {
		return ""
	}
	return strings.TrimSpace(config.APIKey)
}

func validVirusTotalKey(key string) bool {
	if len(key) < 16 || len(key) > 128 {
		return false
	}
	for _, r := range key {
		if r < 33 || r > 126 {
			return false
		}
	}
	return true
}

func saveVirusTotalKey(root, key string) error {
	key = strings.TrimSpace(key)
	if !validVirusTotalKey(key) {
		return fmt.Errorf("VirusTotal API key must contain 16–128 printable ASCII characters without spaces")
	}
	return writeJSONAtomic(filepath.Join(root, "config", "virustotal.local.json"), map[string]string{"api_key": key})
}

func virusTotalChatText(record VirusTotalRecord) string {
	switch record.Status {
	case "found":
		text := fmt.Sprintf("VirusTotal: %d/%d detections", record.Detections.Detected, record.Detections.Total)
		if record.Family != "" {
			text += " · " + record.Family
		}
		return text
	case "not_found":
		return "VirusTotal: file not found"
	case "requires_key":
		return "VirusTotal is not configured; continuing with local analysis"
	default:
		return "VirusTotal is unavailable; continuing with local analysis"
	}
}

func (l *Legacy) analyzeVirusTotal(ctx context.Context, caseID, sha string, emit func(AIStreamEvent)) (record VirusTotalRecord, err error) {
	if emit != nil {
		emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.virustotal.started", Text: "Checking the SHA-256 hash in VirusTotal"})
	}
	record = newVirusTotalService().lookup(ctx, sha, virusTotalAuthKey(l.Root))
	path := filepath.Join(l.Root, "cases", caseID, "artifacts", "static", sha, "virustotal.json")
	if err := writeJSONAtomic(path, record); err != nil {
		return record, err
	}
	manifest, err := l.loadCase(caseID)
	if err != nil {
		return record, err
	}
	sample, err := manifest.sample(sha)
	if err != nil {
		return record, err
	}
	if sample.Analyses == nil {
		sample.Analyses = map[string]any{}
	}
	sample.Analyses["virustotal"] = map[string]any{
		"created_utc": record.CreatedUTC,
		"path":        filepath.ToSlash(filepath.Join("artifacts", "static", sha, "virustotal.json")),
		"status":      record.Status,
		"family":      record.Family,
		"detected":    record.Detections.Detected,
		"total":       record.Detections.Total,
	}
	if err := l.saveCase(manifest); err != nil {
		return record, err
	}
	if emit != nil {
		emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.virustotal.completed", Text: virusTotalChatText(record), Data: map[string]any{"record": record}})
	}
	return record, nil
}
