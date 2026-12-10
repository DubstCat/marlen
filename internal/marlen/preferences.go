package marlen

import (
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path/filepath"
	"strings"
)

type UIPreferences struct {
	Theme         string `json:"theme"`
	SetupComplete bool   `json:"setup_complete"`
}

func loadUIPreferences(appRoot string) UIPreferences {
	preferences := UIPreferences{Theme: "light", SetupComplete: false}
	data, err := os.ReadFile(marlenConfigPath(appRoot, "ui.local.json"))
	if err != nil {
		return preferences
	}
	_ = json.Unmarshal(data, &preferences)
	if preferences.Theme != "dark" && preferences.Theme != "light" {
		preferences.Theme = "light"
	}
	return preferences
}

func saveUIPreferences(appRoot string, preferences UIPreferences) error {
	if preferences.Theme != "dark" && preferences.Theme != "light" {
		return errors.New("theme должен быть light или dark")
	}
	return writeJSONAtomic(marlenConfigPath(appRoot, "ui.local.json"), preferences)
}

func (s *Server) uiPreferences(writer http.ResponseWriter, request *http.Request) error {
	if request.Method == http.MethodGet {
		s.writeJSON(writer, 200, loadUIPreferences(s.legacy.AppRoot))
		return nil
	}
	if request.Method != http.MethodPost {
		return &APIError{Status: 405, Message: "Method not allowed"}
	}
	var payload struct {
		Theme          string `json:"theme"`
		SetupComplete  bool   `json:"setup_complete"`
		Workspace      string `json:"workspace"`
		RemnuxPassword string `json:"remnux_password"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	preferences := loadUIPreferences(s.legacy.AppRoot)
	if payload.Theme != "" {
		preferences.Theme = payload.Theme
	}
	preferences.SetupComplete = preferences.SetupComplete || payload.SetupComplete
	if workspace := strings.TrimSpace(payload.Workspace); workspace != "" && workspace != s.legacy.Root {
		if s.jobs.ActiveCount("") > 0 {
			return &APIError{Status: 409, Message: "Дождитесь завершения активных задач перед сменой workspace"}
		}
		switched, err := NewLegacy(s.legacy.AppRoot, workspace)
		if err != nil {
			return &APIError{Status: 400, Message: err.Error()}
		}
		s.legacy = switched
		s.jobs = NewJobManager(switched.Root)
	}
	if workspace := strings.TrimSpace(payload.Workspace); workspace != "" {
		if err := saveWorkspacePreference(s.legacy.AppRoot, workspace); err != nil {
			return &APIError{Status: 500, Message: err.Error()}
		}
	}
	if payload.RemnuxPassword != "" {
		local := map[string]any{"host": "127.0.0.1", "port": 2222, "username": "remnux", "password": payload.RemnuxPassword}
		if err := writeJSONAtomic(filepath.Join(s.legacy.Root, "config", "remnux.local.json"), local); err != nil {
			return &APIError{Status: 500, Message: err.Error()}
		}
	}
	if err := saveUIPreferences(s.legacy.AppRoot, preferences); err != nil {
		return &APIError{Status: 400, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{"theme": preferences.Theme, "setup_complete": preferences.SetupComplete, "workspace": s.legacy.Root})
	return nil
}
