package main

import (
	"flag"
	"fmt"
	"marlen/internal/marlen"
	"os"
)

func main() {
	cwd, err := os.Getwd()
	if err != nil {
		panic(err)
	}
	appRootFlag := flag.String("app-root", "", "Application directory containing harness.py and sidecar")
	workspaceFlag := flag.String("workspace", "", "Workspace directory containing cases and evidence")
	rootFlag := flag.String("root", "", "Compatibility alias for --workspace")
	host := flag.String("host", "127.0.0.1", "Loopback host")
	port := flag.Int("port", 8765, "HTTP port; 0 chooses a free port")
	noBrowser := flag.Bool("no-browser", false, "Do not open the browser")
	flag.Parse()

	appRoot, err := marlen.ResolveAppRoot(*appRootFlag, cwd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "MARLEN:", err)
		os.Exit(1)
	}
	workspaceChoice := *workspaceFlag
	if workspaceChoice == "" && *rootFlag == "" && os.Getenv("MARLEN_WORKSPACE") == "" {
		workspaceChoice = marlen.WorkspacePreference(appRoot)
	}
	workspace, err := marlen.ResolveWorkspace(workspaceChoice, *rootFlag, cwd)
	if err != nil {
		fmt.Fprintln(os.Stderr, "MARLEN:", err)
		os.Exit(1)
	}
	legacy, err := marlen.NewLegacy(appRoot, workspace)
	if err != nil {
		fmt.Fprintln(os.Stderr, "MARLEN:", err)
		os.Exit(1)
	}
	server, err := marlen.NewServer(legacy, *host, *port)
	if err != nil {
		fmt.Fprintln(os.Stderr, "MARLEN:", err)
		os.Exit(1)
	}
	fmt.Println("MARLEN Go Web UI (loopback only):")
	fmt.Println(server.URL())
	fmt.Printf("Workspace: %s\n", workspace)
	fmt.Println("The token remains valid until the server stops. Press Ctrl+C to stop.")
	if !*noBrowser {
		server.OpenBrowser()
	}
	if err := server.ListenAndServe(); err != nil {
		fmt.Fprintln(os.Stderr, "MARLEN:", err)
		os.Exit(1)
	}
}
