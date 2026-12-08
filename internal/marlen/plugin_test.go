package marlen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

func TestInstallAIPluginUsesSeparateWorkspace(t *testing.T) {
	app := t.TempDir()
	workspace := t.TempDir()
	pluginSource := filepath.Join(app, "plugins", "marlen", "index.mjs")
	if err := os.MkdirAll(filepath.Dir(pluginSource), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginSource, []byte("// test plugin\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	pluginEntry := filepath.Join(app, "sidecar", "node_modules", "@opencode", "plugin", "dist", "promise", "index.js")
	if err := os.MkdirAll(filepath.Dir(pluginEntry), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pluginEntry, []byte("export {}"), 0o600); err != nil {
		t.Fatal(err)
	}
	legacy := &Legacy{AppRoot: app, Root: workspace, Python: "python"}
	if err := installAIPlugin(legacy); err != nil {
		t.Fatal(err)
	}
	// A second install must also replace runtime paths safely after moving the workspace.
	if err := installAIPlugin(legacy); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(workspace, ".opencode", "plugins", "marlen", "runtime.json"))
	if err != nil {
		t.Fatal(err)
	}
	var runtime map[string]string
	if err := json.Unmarshal(data, &runtime); err != nil {
		t.Fatal(err)
	}
	if runtime["workspace"] != workspace || runtime["app_root"] != app || runtime["harness"] != filepath.Join(app, "harness.py") {
		t.Fatalf("unexpected plugin runtime: %+v", runtime)
	}
	if _, err := os.Stat(filepath.Join(app, "cases")); !os.IsNotExist(err) {
		t.Fatal("plugin installation created case data in the application root")
	}
}
