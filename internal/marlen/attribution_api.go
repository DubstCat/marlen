package marlen

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

func (s *Server) attribution(writer http.ResponseWriter, request *http.Request) error {
	if request.Method == http.MethodGet {
		return s.attributionStatus(writer, request)
	}
	if request.Method != http.MethodPost {
		return &APIError{Status: 405, Message: "Method not allowed"}
	}
	var payload struct {
		Action  string `json:"action"`
		CaseID  string `json:"case_id"`
		Sample  string `json:"sample"`
		AuthKey string `json:"auth_key"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	switch payload.Action {
	case "save_key":
		if err := saveAttributionKey(s.legacy.Root, strings.TrimSpace(payload.AuthKey)); err != nil {
			return &APIError{Status: 400, Message: err.Error()}
		}
		s.writeJSON(writer, 200, map[string]any{"auth_key_configured": true})
		return nil
	case "clear_key":
		if err := clearAttributionKey(s.legacy.Root); err != nil {
			return &APIError{Status: 500, Message: err.Error()}
		}
		s.writeJSON(writer, 200, map[string]any{"auth_key_configured": attributionAuthKey(s.legacy.Root) != ""})
		return nil
	case "search":
		return s.attributionSearch(writer, request, payload.CaseID, payload.Sample)
	default:
		return &APIError{Status: 400, Message: "Unknown attribution action"}
	}
}

func (s *Server) attributionStatus(writer http.ResponseWriter, request *http.Request) error {
	sha, err := s.attributionSampleSHA(request.URL.Query().Get("case_id"), request.URL.Query().Get("sample"))
	if err != nil {
		return err
	}
	record, err := s.readAttributionRecord(request.URL.Query().Get("case_id"), sha)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{"record": record, "auth_key_configured": attributionAuthKey(s.legacy.Root) != ""})
	return nil
}

func (s *Server) attributionSampleSHA(caseID, reference string) (string, error) {
	if !validCaseID(caseID) || strings.TrimSpace(reference) == "" {
		return "", &APIError{Status: 400, Message: "Укажите анализ и образец"}
	}
	manifest, err := s.legacy.loadCase(caseID)
	if err != nil {
		return "", &APIError{Status: 404, Message: err.Error()}
	}
	sample, err := manifest.sample(reference)
	if err != nil {
		return "", &APIError{Status: 404, Message: err.Error()}
	}
	return sample.SHA256, nil
}

func (s *Server) readAttributionRecord(caseID, sha string) (*AttributionRecord, error) {
	path := filepath.Join(s.legacy.Root, "cases", caseID, "artifacts", "static", sha, "open-attribution.json")
	data, err := os.ReadFile(path)
	if os.IsNotExist(err) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	var record AttributionRecord
	if err := json.Unmarshal(data, &record); err != nil {
		return nil, err
	}
	return &record, nil
}

func (s *Server) attributionSearch(writer http.ResponseWriter, request *http.Request, caseID, reference string) error {
	sha, err := s.attributionSampleSHA(caseID, reference)
	if err != nil {
		return err
	}
	record := newAttributionService().search(request.Context(), sha, attributionAuthKey(s.legacy.Root))
	path := filepath.Join(s.legacy.Root, "cases", caseID, "artifacts", "static", sha, "open-attribution.json")
	if err := writeJSONAtomic(path, record); err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	manifest, err := s.legacy.loadCase(caseID)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	sample, err := manifest.sample(sha)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	if sample.Analyses == nil {
		sample.Analyses = map[string]any{}
	}
	sample.Analyses["open_attribution"] = map[string]any{
		"created_utc": record.CreatedUTC,
		"path":        filepath.ToSlash(filepath.Join("artifacts", "static", sha, "open-attribution.json")),
		"status":      record.Status,
		"matches":     record.Matches,
	}
	if err := s.legacy.saveCase(manifest); err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{"record": record, "auth_key_configured": attributionAuthKey(s.legacy.Root) != ""})
	return nil
}
