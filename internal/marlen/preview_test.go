package marlen

import (
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

func TestRenderPDFPreview(t *testing.T) {
	if err := exec.Command("python", "-c", "import pymupdf").Run(); err != nil {
		t.Skip("PyMuPDF is not installed")
	}
	root, err := filepath.Abs(filepath.Join("..", ".."))
	if err != nil {
		t.Fatal(err)
	}
	legacy, err := NewLegacy(root)
	if err != nil {
		t.Fatal(err)
	}
	temporary := t.TempDir()
	pdf := filepath.Join(temporary, "report.pdf")
	data, err := os.ReadFile(filepath.Join(root, "Отчёт.pdf"))
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(pdf, data, 0o600); err != nil {
		t.Fatal(err)
	}
	pages, err := legacy.renderPDFPreview(context.Background(), pdf)
	if err != nil {
		t.Fatal(err)
	}
	if len(pages) != 1 {
		t.Fatalf("expected one page, got %d", len(pages))
	}
	png, err := os.ReadFile(pages[0])
	if err != nil {
		t.Fatal(err)
	}
	if len(png) < 8 || string(png[1:4]) != "PNG" {
		t.Fatal("preview is not a PNG")
	}
}
