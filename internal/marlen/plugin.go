package marlen

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
)

func writeFileIfChanged(path string, data []byte) error {
	if existing, err := os.ReadFile(path); err == nil && bytes.Equal(existing, data) {
		return nil
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	temporary, err := os.CreateTemp(filepath.Dir(path), ".marlen-*.tmp")
	if err != nil {
		return err
	}
	name := temporary.Name()
	defer os.Remove(name)
	if err := temporary.Chmod(0o600); err != nil {
		temporary.Close()
		return err
	}
	if _, err := temporary.Write(data); err != nil {
		temporary.Close()
		return err
	}
	if err := temporary.Close(); err != nil {
		return err
	}
	return os.Rename(name, path)
}

func installAIPlugin(legacy *Legacy) error {
	target := filepath.Join(legacy.Root, ".opencode", "plugins", "marlen")
	template, err := os.ReadFile(filepath.Join(legacy.AppRoot, "plugins", "marlen", "index.mjs"))
	if err != nil {
		return fmt.Errorf("MARLEN OpenCode plugin не найден: %w", err)
	}
	modulePath := filepath.Join(legacy.AppRoot, "plugins", "marlen", "node_modules", "@opencode", "plugin", "dist", "promise", "index.js")
	if info, statErr := os.Stat(modulePath); statErr == nil && !info.IsDir() {
		moduleURL := (&url.URL{Scheme: "file", Path: filepath.ToSlash(modulePath)}).String()
		if filepath.VolumeName(modulePath) != "" {
			moduleURL = "file:///" + filepath.ToSlash(modulePath)
		}
		template = bytes.Replace(template, []byte(`from "@opencode/plugin"`), []byte(fmt.Sprintf("from %q", moduleURL)), 1)
	}
	if err := writeFileIfChanged(filepath.Join(target, "index.mjs"), template); err != nil {
		return fmt.Errorf("не удалось установить MARLEN plugin: %w", err)
	}
	packageJSON := []byte("{\"name\":\"@marlen/runtime\",\"private\":true,\"type\":\"module\",\"exports\":\"./index.mjs\"}\n")
	if err := writeFileIfChanged(filepath.Join(target, "package.json"), packageJSON); err != nil {
		return err
	}
	runtime, err := json.MarshalIndent(map[string]string{
		"app_root": legacy.AppRoot, "workspace": legacy.Root, "python": legacy.Python,
		"harness": filepath.Join(legacy.AppRoot, "harness.py"),
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileIfChanged(filepath.Join(target, "runtime.json"), append(runtime, '\n')); err != nil {
		return fmt.Errorf("не удалось записать MARLEN plugin runtime: %w", err)
	}
	return nil
}
