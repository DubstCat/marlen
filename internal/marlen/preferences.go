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
	Language      string `json:"language"`
	SetupComplete bool   `json:"setup_complete"`
}

func loadUIPreferences(appRoot string) UIPreferences {
	preferences := UIPreferences{Theme: "light", Language: "ru", SetupComplete: false}
	data, err := os.ReadFile(marlenConfigPath(appRoot, "ui.local.json"))
	if err != nil {
		return preferences
	}
	_ = json.Unmarshal(data, &preferences)
	if preferences.Theme != "dark" && preferences.Theme != "light" {
		preferences.Theme = "light"
	}
	if preferences.Language != "ru" && preferences.Language != "en" {
		preferences.Language = "ru"
	}
	return preferences
}

func languageInstruction(appRoot string) string {
	if loadUIPreferences(appRoot).Language == "en" {
		return "LANGUAGE REQUIREMENT: Write all human-readable output in English. Keep technical identifiers, hashes, paths, and code unchanged."
	}
	return "LANGUAGE REQUIREMENT: Все текстовые ответы и человекочитаемые поля пиши на русском языке. Технические идентификаторы, хеши, пути и код не изменяй."
}

func saveUIPreferences(appRoot string, preferences UIPreferences) error {
	if preferences.Theme != "dark" && preferences.Theme != "light" {
		return errors.New("theme must be light or dark")
	}
	if preferences.Language == "" {
		preferences.Language = "ru"
	}
	if preferences.Language != "ru" && preferences.Language != "en" {
		return errors.New("language must be ru or en")
	}
	return writeJSONAtomic(marlenConfigPath(appRoot, "ui.local.json"), preferences)
}

func saveRemnuxPassword(root string, password string) error {
	path := filepath.Join(root, "config", "remnux.local.json")
	local := map[string]any{}
	data, err := os.ReadFile(path)
	if err == nil {
		if err := json.Unmarshal(data, &local); err != nil {
			return errors.New("failed to read config/remnux.local.json")
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	if _, exists := local["host"]; !exists {
		local["host"] = "127.0.0.1"
	}
	if _, exists := local["port"]; !exists {
		local["port"] = 2222
	}
	if _, exists := local["username"]; !exists {
		local["username"] = "remnux"
	}
	local["password"] = password
	return writeJSONAtomic(path, local)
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
		Language       string `json:"language"`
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
	if payload.Language != "" {
		preferences.Language = payload.Language
	}
	preferences.SetupComplete = preferences.SetupComplete || payload.SetupComplete
	if workspace := strings.TrimSpace(payload.Workspace); workspace != "" && workspace != s.legacy.Root {
		if s.jobs.ActiveCount("") > 0 {
			return &APIError{Status: 409, Message: "Wait for all active tasks to finish before changing the workspace"}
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
		if err := saveRemnuxPassword(s.legacy.Root, payload.RemnuxPassword); err != nil {
			return &APIError{Status: 500, Message: err.Error()}
		}
	}
	if err := saveUIPreferences(s.legacy.AppRoot, preferences); err != nil {
		return &APIError{Status: 400, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{"theme": preferences.Theme, "language": preferences.Language, "setup_complete": preferences.SetupComplete, "workspace": s.legacy.Root})
	return nil
}
