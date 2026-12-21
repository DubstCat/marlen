package marlen

import (
	"net/http"
	"strings"
)

func (s *Server) virusTotal(writer http.ResponseWriter, request *http.Request) error {
	if request.Method != http.MethodPost {
		return &APIError{Status: 405, Message: "Method not allowed"}
	}
	var payload struct {
		Action string `json:"action"`
		APIKey string `json:"api_key"`
		CaseID string `json:"case_id"`
		Sample string `json:"sample"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	switch payload.Action {
	case "save_key":
		if err := saveVirusTotalKey(s.legacy.Root, payload.APIKey); err != nil {
			return &APIError{Status: 400, Message: err.Error()}
		}
		if payload.CaseID == "" || payload.Sample == "" {
			s.writeJSON(writer, 200, map[string]any{"saved": true, "auth_key_configured": true})
			return nil
		}
		if s.jobs.ActiveCount(payload.CaseID) > 0 {
			s.writeJSON(writer, 202, map[string]any{"saved": true, "lookup_pending": true, "auth_key_configured": true})
			return nil
		}
		return s.lookupVirusTotal(writer, request, payload.CaseID, payload.Sample, true)
	case "lookup":
		if s.jobs.ActiveCount(payload.CaseID) > 0 {
			return &APIError{Status: 409, Message: "Wait for the current analysis to finish before repeating the VirusTotal lookup"}
		}
		return s.lookupVirusTotal(writer, request, payload.CaseID, payload.Sample, false)
	default:
		return &APIError{Status: 400, Message: "Unknown VirusTotal action"}
	}
}

func (s *Server) lookupVirusTotal(writer http.ResponseWriter, request *http.Request, caseID, reference string, saved bool) error {
	if !validCaseID(caseID) || strings.TrimSpace(reference) == "" {
		return &APIError{Status: 400, Message: "Specify an analysis and sample"}
	}
	manifest, err := s.legacy.loadCase(caseID)
	if err != nil {
		return &APIError{Status: 404, Message: err.Error()}
	}
	sample, err := manifest.sample(reference)
	if err != nil {
		return &APIError{Status: 404, Message: err.Error()}
	}
	sha := sample.SHA256
	var emit func(AIStreamEvent)
	for _, job := range s.jobs.List(caseID, 200) {
		if job.SampleSHA256 != sha {
			continue
		}
		if job.Action == "pipeline" || job.Action == "card" || job.Action == "dynamic" {
			jobID := job.ID
			emit = func(event AIStreamEvent) { s.jobs.AddEvent(jobID, event) }
			break
		}
	}
	record, err := s.legacy.analyzeVirusTotal(request.Context(), caseID, sha, emit)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{"saved": saved, "record": record, "auth_key_configured": true})
	return nil
}
