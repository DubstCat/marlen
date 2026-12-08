package marlen

import (
	"encoding/json"
	"net/http"
	"time"
)

func (s *Server) jobStream(writer http.ResponseWriter, request *http.Request) error {
	caseID := request.URL.Query().Get("case_id")
	if caseID != "" && !validCaseID(caseID) {
		return &APIError{Status: 400, Message: "Invalid case id"}
	}
	flusher, ok := writer.(http.Flusher)
	if !ok {
		return &APIError{Status: 500, Message: "Streaming is not supported by this HTTP server"}
	}
	manager := s.jobs
	updates, cancel := manager.Subscribe(caseID)
	defer cancel()
	s.securityHeaders(writer, false)
	writer.Header().Set("Content-Type", "application/x-ndjson; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-cache, no-store")
	writer.Header().Set("X-Accel-Buffering", "no")
	writer.WriteHeader(http.StatusOK)
	encoder := json.NewEncoder(writer)
	if err := encoder.Encode(map[string]any{"type": "snapshot", "jobs": manager.List(caseID, 200)}); err != nil {
		return nil
	}
	flusher.Flush()
	heartbeat := time.NewTicker(15 * time.Second)
	defer heartbeat.Stop()
	for {
		select {
		case <-request.Context().Done():
			return nil
		case update, open := <-updates:
			if !open {
				return nil
			}
			if err := encoder.Encode(update); err != nil {
				return nil
			}
			flusher.Flush()
		case <-heartbeat.C:
			if err := encoder.Encode(map[string]string{"type": "ping"}); err != nil {
				return nil
			}
			flusher.Flush()
		}
	}
}
