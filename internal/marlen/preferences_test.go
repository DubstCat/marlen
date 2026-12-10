package marlen

import (
	"os"
	"path/filepath"
	"testing"
)

func TestUIPreferencesUseUserConfigHome(t *testing.T) {
	appRoot := t.TempDir()
	configHome := t.TempDir()
	t.Setenv("MALRE_CONFIG_HOME", configHome)
	if err := saveUIPreferences(appRoot, UIPreferences{Theme: "dark", SetupComplete: true}); err != nil {
		t.Fatal(err)
	}
	workspace := filepath.Join(t.TempDir(), "workspace")
	if err := saveWorkspacePreference(appRoot, workspace); err != nil {
		t.Fatal(err)
	}
	if got := loadUIPreferences(appRoot); got.Theme != "dark" || !got.SetupComplete {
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

func TestUIPreferencesRejectInvalidTheme(t *testing.T) {
	if err := saveUIPreferences(t.TempDir(), UIPreferences{Theme: "blue"}); err == nil {
		t.Fatal("expected invalid theme error")
	}
}
