package marlen

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"time"
)

const (
	attributionMaxResponseBytes = 1024 * 1024
	attributionMaxIOCItems      = 20
)

type AttributionIOC struct {
	ValueDefanged string `json:"value_defanged"`
	Type          string `json:"type,omitempty"`
	ThreatType    string `json:"threat_type,omitempty"`
	Confidence    int    `json:"confidence,omitempty"`
}

type AttributionProviderResult struct {
	Provider   string           `json:"provider"`
	Status     string           `json:"status"`
	Family     string           `json:"family,omitempty"`
	FileName   string           `json:"file_name,omitempty"`
	FileType   string           `json:"file_type,omitempty"`
	FileSize   string           `json:"file_size,omitempty"`
	Product    string           `json:"product,omitempty"`
	Source     string           `json:"source,omitempty"`
	FirstSeen  string           `json:"first_seen,omitempty"`
	LastSeen   string           `json:"last_seen,omitempty"`
	Trust      *int             `json:"trust,omitempty"`
	Confidence *int             `json:"confidence,omitempty"`
	Tags       []string         `json:"tags,omitempty"`
	IOCs       []AttributionIOC `json:"iocs,omitempty"`
	Error      string           `json:"error,omitempty"`
}

type AttributionRecord struct {
	SchemaVersion int                         `json:"schema_version"`
	CreatedUTC    string                      `json:"created_utc"`
	SampleSHA256  string                      `json:"sample_sha256"`
	Query         map[string]string           `json:"query"`
	Status        string                      `json:"status"`
	Matches       int                         `json:"matches"`
	SampleUpload  bool                        `json:"sample_uploaded"`
	TrustModel    string                      `json:"trust_model"`
	Providers     []AttributionProviderResult `json:"providers"`
}

type attributionService struct {
	client       *http.Client
	circlURL     string
	bazaarURL    string
	threatFoxURL string
}

func newAttributionService() *attributionService {
	return &attributionService{
		client:       &http.Client{Timeout: 12 * time.Second, CheckRedirect: func(_ *http.Request, _ []*http.Request) error { return http.ErrUseLastResponse }},
		circlURL:     "https://hashlookup.circl.lu/lookup/sha256/",
		bazaarURL:    "https://mb-api.abuse.ch/api/v1/",
		threatFoxURL: "https://threatfox-api.abuse.ch/api/v1/",
	}
}

func cleanAttributionText(value any, maximum int) string {
	text := strings.TrimSpace(fmt.Sprint(value))
	if text == "<nil>" {
		return ""
	}
	text = strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == '\t' {
			return ' '
		}
		if r < 32 || r == 127 {
			return -1
		}
		return r
	}, text)
	text = strings.Join(strings.Fields(text), " ")
	if len([]rune(text)) > maximum {
		return string([]rune(text)[:maximum]) + "…"
	}
	return text
}

func attributionInt(value any) (int, bool) {
	switch typed := value.(type) {
	case float64:
		return int(typed), true
	case int:
		return typed, true
	case string:
		parsed, err := strconv.Atoi(strings.TrimSpace(typed))
		return parsed, err == nil
	default:
		return 0, false
	}
}

func attributionStrings(value any, limit int) []string {
	items, _ := value.([]any)
	result := []string{}
	seen := map[string]bool{}
	for _, item := range items {
		text := cleanAttributionText(item, 120)
		if text != "" && !seen[text] {
			seen[text] = true
			result = append(result, text)
			if len(result) >= limit {
				break
			}
		}
	}
	return result
}

func defangAttribution(value any) string {
	text := cleanAttributionText(value, 600)
	text = strings.ReplaceAll(text, "://", "[://]")
	return strings.ReplaceAll(text, ".", "[.]")
}

func (s *attributionService) getJSON(ctx context.Context, method, endpoint string, body []byte, headers map[string]string, target any) (int, error) {
	request, err := http.NewRequestWithContext(ctx, method, endpoint, bytes.NewReader(body))
	if err != nil {
		return 0, err
	}
	for name, value := range headers {
		request.Header.Set(name, value)
	}
	response, err := s.client.Do(request)
	if err != nil {
		return 0, err
	}
	defer response.Body.Close()
	data, err := io.ReadAll(io.LimitReader(response.Body, attributionMaxResponseBytes+1))
	if err != nil {
		return response.StatusCode, err
	}
	if len(data) > attributionMaxResponseBytes {
		return response.StatusCode, errors.New("provider response exceeds 1 MiB")
	}
	if response.StatusCode < 200 || response.StatusCode >= 300 {
		return response.StatusCode, fmt.Errorf("provider HTTP %d", response.StatusCode)
	}
	if err := json.Unmarshal(data, target); err != nil {
		return response.StatusCode, errors.New("provider returned invalid JSON")
	}
	return response.StatusCode, nil
}

func (s *attributionService) lookupCIRCL(ctx context.Context, sha string) AttributionProviderResult {
	result := AttributionProviderResult{Provider: "CIRCL hashlookup"}
	var response map[string]any
	status, err := s.getJSON(ctx, http.MethodGet, s.circlURL+url.PathEscape(sha), nil, map[string]string{"Accept": "application/json"}, &response)
	if status == http.StatusNotFound {
		result.Status = "not_found"
		return result
	}
	if err != nil {
		result.Status = "error"
		result.Error = cleanAttributionText(err, 240)
		return result
	}
	result.Status = "found"
	result.FileName = cleanAttributionText(response["FileName"], 300)
	result.FileSize = cleanAttributionText(response["FileSize"], 40)
	result.Source = cleanAttributionText(response["source"], 200)
	if product, ok := response["ProductCode"].(map[string]any); ok {
		result.Product = cleanAttributionText(product["ProductName"], 400)
		result.FileType = cleanAttributionText(product["ApplicationType"], 160)
	}
	if trust, ok := attributionInt(response["hashlookup:trust"]); ok {
		result.Trust = &trust
	}
	return result
}

func (s *attributionService) lookupBazaar(ctx context.Context, sha, authKey string) AttributionProviderResult {
	result := AttributionProviderResult{Provider: "MalwareBazaar"}
	if authKey == "" {
		result.Status = "requires_key"
		result.Error = "Требуется abuse.ch Auth-Key"
		return result
	}
	form := url.Values{"query": {"get_info"}, "hash": {sha}}.Encode()
	var response struct {
		QueryStatus string           `json:"query_status"`
		Data        []map[string]any `json:"data"`
	}
	_, err := s.getJSON(ctx, http.MethodPost, s.bazaarURL, []byte(form), map[string]string{"Auth-Key": authKey, "Content-Type": "application/x-www-form-urlencoded", "Accept": "application/json"}, &response)
	if err != nil {
		result.Status = "error"
		result.Error = cleanAttributionText(err, 240)
		return result
	}
	if response.QueryStatus == "hash_not_found" || len(response.Data) == 0 {
		result.Status = "not_found"
		return result
	}
	if response.QueryStatus != "ok" {
		result.Status = "error"
		result.Error = cleanAttributionText(response.QueryStatus, 200)
		return result
	}
	item := response.Data[0]
	result.Status = "found"
	result.Family = cleanAttributionText(item["signature"], 200)
	result.FileName = cleanAttributionText(item["file_name"], 300)
	result.FileType = cleanAttributionText(item["file_type"], 120)
	result.FileSize = cleanAttributionText(item["file_size"], 40)
	result.FirstSeen = cleanAttributionText(item["first_seen"], 60)
	result.LastSeen = cleanAttributionText(item["last_seen"], 60)
	result.Source = cleanAttributionText(item["reporter"], 160)
	result.Tags = attributionStrings(item["tags"], 20)
	return result
}

func (s *attributionService) lookupThreatFox(ctx context.Context, sha, authKey string) AttributionProviderResult {
	result := AttributionProviderResult{Provider: "ThreatFox"}
	if authKey == "" {
		result.Status = "requires_key"
		result.Error = "Требуется abuse.ch Auth-Key"
		return result
	}
	payload, _ := json.Marshal(map[string]string{"query": "search_hash", "hash": sha})
	var response struct {
		QueryStatus string           `json:"query_status"`
		Data        []map[string]any `json:"data"`
	}
	_, err := s.getJSON(ctx, http.MethodPost, s.threatFoxURL, payload, map[string]string{"Auth-Key": authKey, "Content-Type": "application/json", "Accept": "application/json"}, &response)
	if err != nil {
		result.Status = "error"
		result.Error = cleanAttributionText(err, 240)
		return result
	}
	if response.QueryStatus != "ok" || len(response.Data) == 0 {
		result.Status = "not_found"
		return result
	}
	result.Status = "found"
	tags := []string{}
	maxConfidence := 0
	for _, item := range response.Data {
		if result.Family == "" {
			result.Family = cleanAttributionText(item["malware_printable"], 200)
			if result.Family == "" {
				result.Family = cleanAttributionText(item["malware"], 200)
			}
		}
		if result.FirstSeen == "" {
			result.FirstSeen = cleanAttributionText(item["first_seen"], 60)
		}
		result.LastSeen = cleanAttributionText(item["last_seen"], 60)
		if confidence, ok := attributionInt(item["confidence_level"]); ok && confidence > maxConfidence {
			maxConfidence = confidence
		}
		if len(result.IOCs) < attributionMaxIOCItems {
			result.IOCs = append(result.IOCs, AttributionIOC{
				ValueDefanged: defangAttribution(item["ioc"]),
				Type:          cleanAttributionText(item["ioc_type"], 80),
				ThreatType:    cleanAttributionText(item["threat_type"], 120),
				Confidence:    func() int { value, _ := attributionInt(item["confidence_level"]); return value }(),
			})
		}
		tags = append(tags, attributionStrings(item["tags"], 20)...)
	}
	if maxConfidence > 0 {
		result.Confidence = &maxConfidence
	}
	seen := map[string]bool{}
	unique := []string{}
	for _, tag := range tags {
		if !seen[tag] && len(unique) < 20 {
			seen[tag] = true
			unique = append(unique, tag)
		}
	}
	result.Tags = unique
	return result
}

func (s *attributionService) search(ctx context.Context, sha, authKey string) AttributionRecord {
	providers := []string{"circl", "bazaar", "threatfox"}
	results := make(map[string]AttributionProviderResult, len(providers))
	var wait sync.WaitGroup
	var resultsMu sync.Mutex
	for _, provider := range providers {
		provider := provider
		wait.Add(1)
		go func() {
			defer wait.Done()
			var result AttributionProviderResult
			switch provider {
			case "circl":
				result = s.lookupCIRCL(ctx, sha)
			case "bazaar":
				result = s.lookupBazaar(ctx, sha, authKey)
			case "threatfox":
				result = s.lookupThreatFox(ctx, sha, authKey)
			}
			resultsMu.Lock()
			results[provider] = result
			resultsMu.Unlock()
		}()
	}
	wait.Wait()
	record := AttributionRecord{
		SchemaVersion: 1,
		CreatedUTC:    time.Now().UTC().Format(time.RFC3339),
		SampleSHA256:  sha,
		Query:         map[string]string{"sha256": sha},
		Status:        "completed",
		SampleUpload:  false,
		TrustModel:    "external_untrusted_context_requires_local_evidence_corroboration",
	}
	for _, provider := range providers {
		result := results[provider]
		if result.Status == "found" {
			record.Matches++
		}
		record.Providers = append(record.Providers, result)
	}
	return record
}

func attributionConfigPath(root string) string {
	return filepath.Join(root, "config", "attribution.local.json")
}

func attributionAuthKey(root string) string {
	if key := strings.TrimSpace(os.Getenv("MALRE_ABUSECH_AUTH_KEY")); key != "" {
		return key
	}
	data, err := os.ReadFile(attributionConfigPath(root))
	if err != nil {
		return ""
	}
	var config struct {
		AbusechAuthKey string `json:"abusech_auth_key"`
	}
	if json.Unmarshal(data, &config) != nil {
		return ""
	}
	return strings.TrimSpace(config.AbusechAuthKey)
}

func validAttributionKey(key string) bool {
	if len(key) < 8 || len(key) > 256 {
		return false
	}
	for _, r := range key {
		if (r < 33 || r > 126) || r == '"' || r == '\\' {
			return false
		}
	}
	return true
}

func saveAttributionKey(root, key string) error {
	if !validAttributionKey(key) {
		return errors.New("Auth-Key должен содержать 8–256 printable ASCII символов без пробелов")
	}
	path := attributionConfigPath(root)
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	data, _ := json.Marshal(map[string]string{"abusech_auth_key": key})
	temporary := path + ".tmp"
	if err := os.WriteFile(temporary, append(data, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(temporary, path)
}

func clearAttributionKey(root string) error {
	if err := os.Remove(attributionConfigPath(root)); err != nil && !os.IsNotExist(err) {
		return err
	}
	return nil
}
