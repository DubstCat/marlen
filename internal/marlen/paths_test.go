package marlen

import (
	"os"
	"path/filepath"
	"testing"
)

func TestResolveWorkspacePrecedence(t *testing.T) {
	t.Setenv("MARLEN_WORKSPACE", "from-environment")
	got, err := ResolveWorkspace("from-flag", "from-root", "from-cwd")
	if err != nil || got != filepath.Join(mustAbs(t, "from-flag")) {
		t.Fatalf("explicit workspace did not win: %q, %v", got, err)
	}
	got, err = ResolveWorkspace("", "from-root", "from-cwd")
	if err != nil || got != mustAbs(t, "from-root") {
		t.Fatalf("compatibility root did not win: %q, %v", got, err)
	}
	got, err = ResolveWorkspace("", "", "from-cwd")
	if err != nil || got != mustAbs(t, "from-environment") {
		t.Fatalf("environment workspace not used: %q, %v", got, err)
	}
}

func TestResolveAppRootFromExplicitPortableDirectory(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "sidecar"), 0o755); err != nil {
		t.Fatal(err)
	}
	for _, path := range []string{filepath.Join(root, "harness.py"), filepath.Join(root, "sidecar", "index.mjs")} {
		if err := os.WriteFile(path, []byte("test"), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	cwd := t.TempDir()
	got, err := ResolveAppRoot(root, cwd)
	if err != nil || got != root {
		t.Fatalf("unexpected app root: %q, %v", got, err)
	}
}

func TestEnsureWorkspaceHarnessConfigSeedsOnce(t *testing.T) {
	appRoot := t.TempDir()
	workspace := t.TempDir()
	if err := os.MkdirAll(filepath.Join(appRoot, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	source := []byte(`{"safety":{"allow_remnux_sample_execution":true}}`)
	if err := os.WriteFile(filepath.Join(appRoot, "config", "harness.json"), source, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureWorkspaceHarnessConfig(appRoot, workspace); err != nil {
		t.Fatal(err)
	}
	target := filepath.Join(workspace, "config", "harness.json")
	if got, err := os.ReadFile(target); err != nil || string(got) != string(source) {
		t.Fatalf("public config was not inherited: %q, %v", got, err)
	}
	custom := []byte(`{"safety":{"allow_remnux_sample_execution":false}}`)
	if err := os.WriteFile(target, custom, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := ensureWorkspaceHarnessConfig(appRoot, workspace); err != nil {
		t.Fatal(err)
	}
	if got, err := os.ReadFile(target); err != nil || string(got) != string(custom) {
		t.Fatalf("existing workspace config was overwritten: %q, %v", got, err)
	}
}

func TestWorkspacePreferenceRoundTrip(t *testing.T) {
	root := t.TempDir()
	workspace := filepath.Join(root, "workspace with spaces")
	if err := saveWorkspacePreference(root, workspace); err != nil {
		t.Fatal(err)
	}
	if got := WorkspacePreference(root); got != workspace {
		t.Fatalf("unexpected workspace preference: %q", got)
	}
}

func mustAbs(t *testing.T, path string) string {
	t.Helper()
	absolute, err := filepath.Abs(path)
	if err != nil {
		t.Fatal(err)
	}
	return absolute
}
