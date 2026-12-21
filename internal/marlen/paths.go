package marlen

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"
)

func isAppRoot(path string) bool {
	if path == "" {
		return false
	}
	for _, name := range []string{filepath.Join("sidecar", "index.mjs"), "harness.py"} {
		info, err := os.Stat(filepath.Join(path, name))
		if err != nil || info.IsDir() {
			return false
		}
	}
	return true
}

func ResolveAppRoot(explicit, cwd string) (string, error) {
	candidates := []string{explicit, os.Getenv("MARLEN_APP_ROOT")}
	if isAppRoot(cwd) {
		candidates = append(candidates, cwd)
	}
	if executable, err := os.Executable(); err == nil {
		candidates = append(candidates, filepath.Dir(executable))
	}
	candidates = append(candidates, cwd)
	for _, candidate := range candidates {
		if candidate == "" {
			continue
		}
		absolute, err := filepath.Abs(candidate)
		if err == nil && isAppRoot(absolute) {
			return absolute, nil
		}
	}
	return "", errors.New("не найден каталог приложения MARLEN (harness.py и sidecar/index.mjs); используйте --app-root или MARLEN_APP_ROOT")
}

func marlenConfigPath(appRoot, name string) string {
	if directory := os.Getenv("MARLEN_CONFIG_HOME"); directory != "" {
		return filepath.Join(directory, name)
	}
	return filepath.Join(appRoot, "config", name)
}

func WorkspacePreference(appRoot string) string {
	data, err := os.ReadFile(marlenConfigPath(appRoot, "marlen-workspace.json"))
	if err != nil {
		return ""
	}
	var value struct {
		Workspace string `json:"workspace"`
	}
	if json.Unmarshal(data, &value) != nil {
		return ""
	}
	return value.Workspace
}

func saveWorkspacePreference(appRoot, workspace string) error {
	return writeJSONAtomic(marlenConfigPath(appRoot, "marlen-workspace.json"), map[string]string{"workspace": workspace})
}

func ensureWorkspaceHarnessConfig(appRoot, workspace string) error {
	if filepath.Clean(appRoot) == filepath.Clean(workspace) {
		return nil
	}
	target := filepath.Join(workspace, "config", "harness.json")
	if _, err := os.Stat(target); err == nil {
		return nil
	} else if !os.IsNotExist(err) {
		return err
	}
	data, err := os.ReadFile(filepath.Join(appRoot, "config", "harness.json"))
	if os.IsNotExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	file, err := os.OpenFile(target, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0o600)
	if os.IsExist(err) {
		return nil
	}
	if err != nil {
		return err
	}
	if _, err := file.Write(data); err != nil {
		file.Close()
		os.Remove(target)
		return err
	}
	return file.Close()
}

func ResolveWorkspace(explicit, compatibilityRoot, cwd string) (string, error) {
	selected := explicit
	if selected == "" {
		selected = compatibilityRoot
	}
	if selected == "" {
		selected = os.Getenv("MARLEN_WORKSPACE")
	}
	if selected == "" {
		selected = cwd
	}
	return filepath.Abs(selected)
}
