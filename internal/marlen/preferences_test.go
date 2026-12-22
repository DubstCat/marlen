package marlen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestUIPreferencesUseUserConfigHome(t *testing.T) {
	appRoot := t.TempDir()
	configHome := t.TempDir()
	t.Setenv("MARLEN_CONFIG_HOME", configHome)
	if err := saveUIPreferences(appRoot, UIPreferences{Theme: "dark", Language: "en", SetupComplete: true}); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := saveWorkspacePreference(appRoot, workspace); err != nil {
		t.Fatal(err)
	}
	if got := loadUIPreferences(appRoot); got.Theme != "dark" || got.Language != "en" || !got.SetupComplete {
		t.Fatalf("unexpected preferences: %+v", got)
	}
	if got := WorkspacePreference(appRoot); got != workspace {
		t.Fatalf("unexpected workspace: %q", got)
	}
	for _, name := range []string{"ui.local.json", "marlen-workspace.json"} {
		if _, err := os.Stat(filepath.Join(configHome, name)); err != nil {
			t.Fatalf("preference was not stored in config home: %v", err)
		}
		if _, err := os.Stat(filepath.Join(appRoot, "config", name)); !os.IsNotExist(err) {
			t.Fatalf("preference leaked into app root: %s", name)
		}
	}
}

func TestLanguageInstructionFollowsPreferences(t *testing.T) {
	appRoot := t.TempDir()
	t.Setenv("MARLEN_CONFIG_HOME", t.TempDir())
	if got := languageInstruction(appRoot); !strings.Contains(got, "русском") {
		t.Fatalf("default language should be Russian: %q", got)
	}
	if err := saveUIPreferences(appRoot, UIPreferences{Theme: "light", Language: "en"}); err != nil {
		t.Fatal(err)
	}
	if got := languageInstruction(appRoot); !strings.Contains(got, "in English") {
		t.Fatalf("English preference was not applied: %q", got)
	}
}

func TestUIPreferencesRejectInvalidTheme(t *testing.T) {
	if err := saveUIPreferences(t.TempDir(), UIPreferences{Theme: "blue"}); err == nil {
		t.Fatal("expected invalid theme error")
	}
}

func TestUIPreferencesRejectInvalidLanguage(t *testing.T) {
	if err := saveUIPreferences(t.TempDir(), UIPreferences{Theme: "light", Language: "de"}); err == nil {
		t.Fatal("expected invalid language error")
	}
}

func TestSaveRemnuxPasswordPreservesLibvirtSettings(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(root, "config", "remnux.local.json")
	original := `{"vm_backend":"libvirt","vm_name":"remnux-qemu","libvirt_uri":"qemu:///system","host":"192.168.153.50","port":22,"username":"remnux","password":"old"}`
	if err := os.WriteFile(path, []byte(original), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := saveRemnuxPassword(root, "new-secret"); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var saved map[string]any
	if err := json.Unmarshal(data, &saved); err != nil {
		t.Fatal(err)
	}
	if saved["vm_backend"] != "libvirt" || saved["vm_name"] != "remnux-qemu" || saved["libvirt_uri"] != "qemu:///system" {
		t.Fatalf("libvirt settings were lost: %+v", saved)
	}
	if saved["host"] != "192.168.153.50" || saved["port"] != float64(22) {
		t.Fatalf("SSH endpoint was overwritten: %+v", saved)
	}
	if saved["password"] != "new-secret" {
		t.Fatal("password was not updated")
	}
}
