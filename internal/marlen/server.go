package marlen

import (
	"context"
	"embed"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"mime"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

//go:embed static/*
var staticFiles embed.FS

type Server struct {
	workspaceMu sync.RWMutex
	legacy      *Legacy
	host        string
	port        int
	token       string
	jobs        *JobManager
	mux         *http.ServeMux
	listener    net.Listener
}

func NewServer(legacy *Legacy, host string, port int) (*Server, error) {
	ip := net.ParseIP(host)
	if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		return nil, fmt.Errorf("MARLEN Web UI only allows a loopback host; got %q", host)
	}
	listener, err := net.Listen("tcp", fmt.Sprintf("%s:%d", host, port))
	if err != nil {
		return nil, err
	}
	server := &Server{legacy: legacy, host: host, port: listener.Addr().(*net.TCPAddr).Port, token: randomID() + randomID(), jobs: NewJobManager(legacy.Root), mux: http.NewServeMux(), listener: listener}
	server.routes()
	return server, nil
}

func (s *Server) URL() string {
	host := s.host
	if strings.Contains(host, ":") {
		host = "[" + host + "]"
	}
	return fmt.Sprintf("http://%s:%d/?token=%s", host, s.port, url.QueryEscape(s.token))
}

func (s *Server) ListenAndServe() error {
	return http.Serve(s.listener, s.mux)
}

func (s *Server) OpenBrowser() {
	switch runtime.GOOS {
	case "windows":
		_ = exec.Command("rundll32", "url.dll,FileProtocolHandler", s.URL()).Start()
	case "linux":
		_ = exec.Command("xdg-open", s.URL()).Start()
	default:
		_ = exec.Command("open", s.URL()).Start()
	}
}

func (s *Server) routes() {
	s.mux.HandleFunc("/", s.handleStatic)
	s.mux.HandleFunc("/api/", s.handleAPI)
}

func (s *Server) handleStatic(writer http.ResponseWriter, request *http.Request) {
	if !s.validHost(request) {
		s.writeError(writer, &APIError{Status: 403, Message: "Invalid Host header"})
		return
	}
	name := "index.html"
	contentType := "text/html; charset=utf-8"
	switch request.URL.Path {
	case "/", "/index.html":
	case "/app.js":
		name, contentType = "app.js", "text/javascript; charset=utf-8"
	case "/i18n.js":
		name, contentType = "i18n.js", "text/javascript; charset=utf-8"
	case "/styles.css":
		name, contentType = "styles.css", "text/css; charset=utf-8"
	case "/favicon.ico":
		writer.WriteHeader(204)
		return
	default:
		s.writeError(writer, &APIError{Status: 404, Message: "Not found"})
		return
	}
	data, err := fs.ReadFile(staticFiles, "static/"+name)
	if err != nil {
		s.writeError(writer, &APIError{Status: 404, Message: "UI asset not found"})
		return
	}
	s.securityHeaders(writer, false)
	writer.Header().Set("Content-Type", contentType)
	writer.Header().Set("Cache-Control", "no-cache")
	writer.Header().Set("Content-Length", strconv.Itoa(len(data)))
	writer.WriteHeader(200)
	_, _ = writer.Write(data)
}

func (s *Server) handleAPI(writer http.ResponseWriter, request *http.Request) {
	if !s.validHost(request) {
		s.writeError(writer, &APIError{Status: 403, Message: "Invalid Host header"})
		return
	}
	if !s.authorized(request) {
		s.writeError(writer, &APIError{Status: 401, Message: "X-Malre-Token is required"})
		return
	}
	if request.Method != "GET" && request.Method != "HEAD" && !s.validOrigin(request) {
		s.writeError(writer, &APIError{Status: 403, Message: "Invalid Origin header"})
		return
	}
	defer func() {
		if recovered := recover(); recovered != nil {
			s.writeError(writer, &APIError{Status: 500, Message: fmt.Sprintf("Internal Go UI error: %v", recovered)})
		}
	}()
	var err error
	if request.URL.Path == "/api/jobs/stream" && request.Method == "GET" {
		err = s.jobStream(writer, request)
	} else if request.URL.Path == "/api/workspace" && request.Method == "POST" {
		err = s.setWorkspace(writer, request)
	} else if request.Method == "DELETE" && strings.HasPrefix(request.URL.Path, "/api/cases/") {
		// Block new analysis/chat submissions between the active-job check and rename.
		s.workspaceMu.Lock()
		err = s.routeAPI(writer, request)
		s.workspaceMu.Unlock()
	} else {
		s.workspaceMu.RLock()
		err = s.routeAPI(writer, request)
		s.workspaceMu.RUnlock()
	}
	if err != nil {
		s.writeError(writer, err)
	}
}

func (s *Server) routeAPI(writer http.ResponseWriter, request *http.Request) error {
	path := request.URL.Path
	switch {
	case path == "/api/workspace" && request.Method == "GET":
		s.writeJSON(writer, 200, map[string]any{"workspace": s.legacy.Root, "app_root": s.legacy.AppRoot})
	case path == "/api/overview" && request.Method == "GET":
		s.writeJSON(writer, 200, s.legacy.overview(s.jobs))
	case path == "/api/models" && request.Method == "GET":
		models, err := s.legacy.models(request.Context())
		if err != nil {
			return &APIError{Status: 503, Message: err.Error()}
		}
		s.writeJSON(writer, 200, models)
	case path == "/api/cases" && request.Method == "GET":
		s.writeJSON(writer, 200, map[string]any{"cases": s.legacy.listCases()})
	case path == "/api/cases" && request.Method == "POST":
		return s.createCase(writer, request)
	case path == "/api/samples" && request.Method == "GET":
		s.writeJSON(writer, 200, s.legacy.library())
	case path == "/api/auto-intake" && request.Method == "POST":
		return s.autoIntake(writer, request)
	case path == "/api/analysis" && request.Method == "POST":
		return s.analysis(writer, request)
	case path == "/api/chat" && request.Method == "POST":
		return s.chat(writer, request)
	case path == "/api/virustotal":
		return s.virusTotal(writer, request)
	case path == "/api/ui-preferences":
		return s.uiPreferences(writer, request)
	case path == "/api/permission" && request.Method == "POST":
		return s.permissionReply(writer, request)
	case path == "/api/remnux" && request.Method == "POST":
		return s.remnuxAction(writer, request)
	case path == "/api/jobs" && request.Method == "GET":
		s.writeJSON(writer, 200, map[string]any{"jobs": s.jobs.List(request.URL.Query().Get("case_id"), 200)})
	case strings.HasPrefix(path, "/api/jobs/") && request.Method == "GET":
		job := s.jobs.Get(strings.TrimPrefix(path, "/api/jobs/"))
		if job == nil {
			return &APIError{Status: 404, Message: "Job not found"}
		}
		s.writeJSON(writer, 200, job)
	case path == "/api/report-preview" && request.Method == "GET":
		return s.reportPreview(writer, request)
	case path == "/api/artifact" && request.Method == "GET":
		return s.artifact(writer, request)
	case strings.HasPrefix(path, "/api/cases/") && request.Method == "DELETE":
		caseID := strings.TrimPrefix(path, "/api/cases/")
		return s.deleteCase(writer, request, caseID)
	case strings.HasPrefix(path, "/api/cases/") && request.Method == "GET":
		caseID := strings.TrimPrefix(path, "/api/cases/")
		detail, err := s.legacy.caseDetail(caseID, s.jobs)
		if err != nil {
			return &APIError{Status: 404, Message: err.Error()}
		}
		s.writeJSON(writer, 200, detail)
	case strings.HasPrefix(path, "/api/cases/") && strings.HasSuffix(path, "/samples") && request.Method == "POST":
		caseID := strings.TrimSuffix(strings.TrimPrefix(path, "/api/cases/"), "/samples")
		return s.uploadSample(writer, request, caseID)
	case strings.HasPrefix(path, "/api/cases/") && strings.HasSuffix(path, "/status") && request.Method == "POST":
		caseID := strings.TrimSuffix(strings.TrimPrefix(path, "/api/cases/"), "/status")
		return s.caseStatus(writer, request, caseID)
	default:
		return &APIError{Status: 404, Message: "Not found"}
	}
	return nil
}

func (s *Server) setWorkspace(writer http.ResponseWriter, request *http.Request) error {
	var payload struct {
		Path string `json:"path"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	if strings.TrimSpace(payload.Path) == "" {
		return &APIError{Status: 400, Message: "Specify a workspace path"}
	}
	s.workspaceMu.Lock()
	defer s.workspaceMu.Unlock()
	if s.jobs.ActiveCount("") > 0 {
		return &APIError{Status: 409, Message: "Wait for all active tasks to finish before changing the workspace"}
	}
	switched, err := NewLegacy(s.legacy.AppRoot, payload.Path)
	if err != nil {
		return &APIError{Status: 400, Message: err.Error()}
	}
	if err := saveWorkspacePreference(s.legacy.AppRoot, switched.Root); err != nil {
		return &APIError{Status: 500, Message: "Failed to save the workspace selection: " + err.Error()}
	}
	s.legacy = switched
	s.jobs = NewJobManager(switched.Root)
	s.writeJSON(writer, 200, map[string]any{"workspace": switched.Root, "app_root": switched.AppRoot})
	return nil
}

func (s *Server) createCase(writer http.ResponseWriter, request *http.Request) error {
	var payload struct {
		CaseID  string `json:"case_id"`
		Title   string `json:"title"`
		Analyst string `json:"analyst"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	var caseID string
	var err error
	if payload.CaseID != "" {
		if !validCaseID(payload.CaseID) {
			return &APIError{Status: 400, Message: "Invalid case id"}
		}
		_, err = s.legacy.runPython(request.Context(), "init-case", payload.CaseID, "--title", payload.Title, "--analyst", payload.Analyst)
		caseID = payload.CaseID
	} else {
		caseID, err = s.legacy.createCaseAuto(payload.Title, payload.Analyst)
	}
	if err != nil {
		return &APIError{Status: 400, Message: err.Error()}
	}
	manifest, err := s.legacy.loadCase(caseID)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	s.writeJSON(writer, 201, map[string]any{"case": manifest, "path": filepath.Join(s.legacy.Root, "cases", caseID)})
	return nil
}

func (s *Server) autoIntake(writer http.ResponseWriter, request *http.Request) error {
	caseID, sample, err := s.receiveIntake(request, "")
	if err != nil {
		return err
	}
	manifest, err := s.legacy.loadCase(caseID)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	s.writeJSON(writer, 201, map[string]any{"case": manifest, "sample": sample, "created": true})
	return nil
}

func (s *Server) uploadSample(writer http.ResponseWriter, request *http.Request, caseID string) error {
	_, sample, err := s.receiveIntake(request, caseID)
	if err != nil {
		return err
	}
	s.writeJSON(writer, 201, map[string]any{"sample": sample, "created": true})
	return nil
}

func (s *Server) receiveIntake(request *http.Request, existingCaseID string) (string, Sample, error) {
	if existingCaseID != "" && s.jobs.ActiveCount(existingCaseID) > 0 {
		return "", Sample{}, &APIError{Status: 409, Message: "Wait for the active analysis task to finish"}
	}
	length, err := strconv.ParseInt(request.Header.Get("Content-Length"), 10, 64)
	if err != nil || length < 0 || length > 256*1024*1024 {
		return "", Sample{}, &APIError{Status: 413, Message: "Invalid or oversized upload"}
	}
	filename := safeFilename(request.URL.Query().Get("filename"))
	uploadDir := filepath.Join(s.legacy.Root, "quarantine", "upload-"+randomID())
	if err := os.MkdirAll(uploadDir, 0o700); err != nil {
		return "", Sample{}, &APIError{Status: 500, Message: err.Error()}
	}
	defer os.RemoveAll(uploadDir)
	source := filepath.Join(uploadDir, filename)
	file, err := os.OpenFile(source, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
	if err != nil {
		return "", Sample{}, &APIError{Status: 500, Message: err.Error()}
	}
	written, err := io.CopyN(file, request.Body, length)
	_ = file.Close()
	if err != nil || written != length {
		return "", Sample{}, &APIError{Status: 400, Message: "Unexpected end of upload"}
	}
	caseID := existingCaseID
	if caseID == "" {
		caseID, err = s.legacy.createCaseAuto(filename, request.URL.Query().Get("analyst"))
		if err != nil {
			return "", Sample{}, &APIError{Status: 400, Message: err.Error()}
		}
	}
	sample, err := s.legacy.intake(caseID, source, "Web UI drag-and-drop auto analysis", request.URL.Query().Get("analyst"))
	if err != nil {
		if existingCaseID == "" {
			_ = os.RemoveAll(filepath.Join(s.legacy.Root, "cases", caseID))
		}
		return "", Sample{}, &APIError{Status: 400, Message: err.Error()}
	}
	return caseID, sample, nil
}

func (s *Server) analysis(writer http.ResponseWriter, request *http.Request) error {
	var payload struct {
		Action                string `json:"action"`
		CaseID                string `json:"case_id"`
		Sample                string `json:"sample"`
		Analyst               string `json:"analyst"`
		Runtime               string `json:"runtime"`
		TimeoutSeconds        int    `json:"timeout_seconds"`
		Confirmation          string `json:"confirmation"`
		AcknowledgeIsolatedVM bool   `json:"acknowledge_isolated_vm"`
		Verdict               string `json:"verdict"`
		Confidence            string `json:"confidence"`
		VerdictNotes          string `json:"verdict_notes"`
		Model                 Model  `json:"model"`
		ArchivePassword       string `json:"archive_password"`
		PermissionMode        string `json:"permission_mode"`
		Swarm                 bool   `json:"swarm"`
		WorkerModel           Model  `json:"worker_model"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	if !validCaseID(payload.CaseID) {
		return &APIError{Status: 400, Message: "Invalid case id"}
	}
	if s.jobs.ActiveCount(payload.CaseID) > 0 {
		return &APIError{Status: 409, Message: "A task is already running for this analysis"}
	}
	if payload.Action == "verify" || payload.Action == "summary" {
		job := s.jobs.Submit(payload.Action, payload.Action+" "+payload.CaseID, payload.CaseID, "", func(job *Job) (any, error) {
			output, err := s.legacy.runPython(context.Background(), payload.Action, payload.CaseID, "--analyst", payload.Analyst)
			return map[string]any{"output": output}, err
		})
		s.writeJSON(writer, 202, job)
		return nil
	}
	manifest, err := s.legacy.loadCase(payload.CaseID)
	if err != nil {
		return &APIError{Status: 404, Message: err.Error()}
	}
	sample, err := manifest.sample(payload.Sample)
	if err != nil {
		return &APIError{Status: 404, Message: err.Error()}
	}
	sha := sample.SHA256
	model := payload.Model
	if model.ID == "" {
		model = s.legacy.DefaultModel
	}
	var callback func(job *Job) (any, error)
	switch payload.Action {
	case "pipeline", "triage", "iocs":
		callback = func(job *Job) (any, error) {
			return s.legacy.staticPipeline(context.Background(), payload.CaseID, sha, model, payload.ArchivePassword, payload.PermissionMode, payload.Swarm, payload.WorkerModel, func(event AIStreamEvent) { s.jobs.AddEvent(job.ID, event) })
		}
	case "card":
		callback = func(job *Job) (any, error) {
			analysis, err := s.legacy.analyzeAI(context.Background(), payload.CaseID, sha, model, payload.PermissionMode, func(event AIStreamEvent) { s.jobs.AddEvent(job.ID, event) })
			if err != nil {
				return nil, err
			}
			return map[string]any{"verdict": analysis.Result.Verdict, "confidence": analysis.Result.Confidence, "model": analysis.Model}, s.legacy.generateAIReport(context.Background(), payload.CaseID, sha, analysis, payload.PermissionMode, func(event AIStreamEvent) { s.jobs.AddEvent(job.ID, event) })
		}
	case "dynamic":
		if payload.Confirmation != "EXECUTE_IN_REMNUX" || !payload.AcknowledgeIsolatedVM {
			return &APIError{Status: 400, Message: "Dynamic run requires confirmation and isolated VM acknowledgement"}
		}
		if payload.TimeoutSeconds == 0 {
			payload.TimeoutSeconds = 60
		}
		if payload.Runtime == "" {
			payload.Runtime = "auto"
		}
		callback = func(job *Job) (any, error) {
			emit := func(event AIStreamEvent) { s.jobs.AddEvent(job.ID, event) }
			result, runErr := s.legacy.runPythonDynamic(context.Background(), payload.CaseID, sha, payload.Runtime, payload.TimeoutSeconds, payload.Analyst, emit)
			summary := dynamicRunSummary(result)
			if summary == nil && runErr == nil {
				runErr = fmt.Errorf("dynamic-remnux returned result without run metadata")
			}
			if summary != nil {
				emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.dynamic.completed", Text: fmt.Sprintf("Dynamic analysis completed: %v", summary["status"]), Data: map[string]any{"run": summary}})
			}
			if runErr != nil {
				emit(AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "analysis.dynamic.failed", Text: "Dynamic analysis failed", Data: map[string]any{"error": runErr.Error()}})
				return nil, runErr
			}
			analysis, err := s.legacy.analyzeAI(context.Background(), payload.CaseID, sha, model, payload.PermissionMode, emit)
			if err != nil {
				return nil, err
			}
			output := fmt.Sprintf("Run %v; status=%v; runtime=%v; returncode=%v", summary["run_id"], summary["status"], summary["runtime"], summary["returncode"])
			return map[string]any{"verdict": analysis.Result.Verdict, "confidence": analysis.Result.Confidence, "model": analysis.Model, "dynamic_output": output, "dynamic_run": summary}, s.legacy.generateAIReport(context.Background(), payload.CaseID, sha, analysis, payload.PermissionMode, emit)
		}
	default:
		return &APIError{Status: 400, Message: "Unknown analysis action"}
	}
	job := s.jobs.Submit(payload.Action, payload.Action+" "+sha[:12], payload.CaseID, sha, callback)
	s.writeJSON(writer, 202, job)
	return nil
}

func (s *Server) chat(writer http.ResponseWriter, request *http.Request) error {
	var payload struct {
		CaseID         string `json:"case_id"`
		Sample         string `json:"sample"`
		Message        string `json:"message"`
		Model          Model  `json:"model"`
		PermissionMode string `json:"permission_mode"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	if !validCaseID(payload.CaseID) || strings.TrimSpace(payload.Message) == "" {
		return &APIError{Status: 400, Message: "Specify an analysis, sample, and non-empty message"}
	}
	if len(payload.Message) > 8000 {
		return &APIError{Status: 400, Message: "Message exceeds 8000 characters"}
	}
	manifest, err := s.legacy.loadCase(payload.CaseID)
	if err != nil {
		return &APIError{Status: 404, Message: err.Error()}
	}
	sample, err := manifest.sample(payload.Sample)
	if err != nil {
		return &APIError{Status: 404, Message: err.Error()}
	}
	sessionID := ""
	if analysis, ok := sample.Analyses["ai_analysis"].(map[string]any); ok {
		sessionID, _ = analysis["session_id"].(string)
	}
	if sessionID == "" {
		sessionID = s.jobs.AISession(payload.CaseID, sample.SHA256)
	}
	if sessionID == "" {
		return &APIError{Status: 409, Message: "The AI session has not been created yet. Wait for AI analysis to start."}
	}
	job, err := s.jobs.TrySubmitChat(payload.CaseID, sample.SHA256, sessionID, payload.Message, func(job *Job) (any, error) {
		return s.legacy.chatAI(context.Background(), sessionID, payload.CaseID, sample.SHA256, payload.Message, payload.Model, job.ID, payload.PermissionMode, func(event AIStreamEvent) { s.jobs.AddEvent(job.ID, event) })
	})
	if err != nil {
		return &APIError{Status: 409, Message: err.Error()}
	}
	s.writeJSON(writer, 202, job)
	return nil
}

func (s *Server) permissionReply(writer http.ResponseWriter, request *http.Request) error {
	var payload struct {
		JobID     string `json:"job_id"`
		RequestID string `json:"request_id"`
		Decision  string `json:"decision"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	if payload.JobID == "" || payload.RequestID == "" || (payload.Decision != "once" && payload.Decision != "reject") {
		return &APIError{Status: 400, Message: "Invalid permission reply"}
	}
	job := s.jobs.Get(payload.JobID)
	if job == nil || job.SessionID == "" || (job.Action != "pipeline" && job.Action != "card" && job.Action != "dynamic" && job.Action != "chat") {
		return &APIError{Status: 404, Message: "AI job or session not found"}
	}
	response, err := s.legacy.runSidecar(request.Context(), "permission-reply", map[string]any{
		"sessionID": job.SessionID, "requestID": payload.RequestID, "decision": payload.Decision,
		"directory": s.legacy.Root, "sampleSHA256": job.SampleSHA256, "caseID": job.CaseID,
	})
	if err != nil {
		return &APIError{Status: 409, Message: err.Error()}
	}
	s.jobs.AddEvent(job.ID, AIStreamEvent{Time: time.Now().UTC().Format(time.RFC3339), Type: "session.permission", Data: map[string]any{"requestID": payload.RequestID, "decision": payload.Decision}})
	s.writeJSON(writer, 200, map[string]any{"ok": response.Ok, "decision": payload.Decision})
	return nil
}

func (s *Server) remnuxAction(writer http.ResponseWriter, request *http.Request) error {
	var payload struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	command := "remnux-check"
	if payload.Action == "prepare" {
		command = "remnux-prepare"
	} else if payload.Action != "check" {
		return &APIError{Status: 400, Message: "Unknown Sandbox action"}
	}
	job := s.jobs.Submit("remnux-"+payload.Action, "Sandbox "+payload.Action, "", "", func(job *Job) (any, error) {
		output, err := s.legacy.runPython(context.Background(), command, "--json")
		var result any
		if json.Unmarshal([]byte(output), &result) != nil {
			result = map[string]any{"output": output}
		}
		return result, err
	})
	s.writeJSON(writer, 202, job)
	return nil
}

func (s *Server) caseStatus(writer http.ResponseWriter, request *http.Request, caseID string) error {
	var payload struct {
		Status  string `json:"status"`
		Analyst string `json:"analyst"`
		Notes   string `json:"notes"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	if s.jobs.ActiveCount(caseID) > 0 {
		return &APIError{Status: 409, Message: "Wait for the active analysis task to finish"}
	}
	_, err := s.legacy.runPython(request.Context(), "set-status", caseID, payload.Status, "--analyst", payload.Analyst, "--notes", payload.Notes)
	if err != nil {
		return &APIError{Status: 400, Message: err.Error()}
	}
	manifest, err := s.legacy.loadCase(caseID)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{"case": manifest})
	return nil
}

func (s *Server) deleteCase(writer http.ResponseWriter, request *http.Request, caseID string) error {
	var payload struct {
		Confirmation string `json:"confirmation"`
	}
	if err := decodeJSON(request, &payload); err != nil {
		return err
	}
	if s.jobs.ActiveCount(caseID) > 0 {
		return &APIError{Status: 409, Message: "Wait for all analysis tasks, including chat, to finish"}
	}
	trashPath, err := s.legacy.deleteCase(caseID, payload.Confirmation)
	if err != nil {
		status := 400
		if os.IsNotExist(err) {
			status = 404
		}
		return &APIError{Status: status, Message: err.Error()}
	}
	s.writeJSON(writer, 200, map[string]any{
		"deleted":    true,
		"case_id":    caseID,
		"trash_path": filepath.ToSlash(filepath.Join("quarantine", "deleted-cases", filepath.Base(trashPath))),
	})
	return nil
}

func (s *Server) resolveReportPDF(caseID, requested string) (string, error) {
	if !validCaseID(caseID) {
		return "", &APIError{Status: 400, Message: "Invalid case id"}
	}
	caseDir := filepath.Join(s.legacy.Root, "cases", caseID)
	absolute, err := filepath.Abs(filepath.Join(caseDir, filepath.FromSlash(requested)))
	if err != nil || !strings.HasPrefix(absolute, caseDir+string(os.PathSeparator)) {
		return "", &APIError{Status: 404, Message: "Artifact not found"}
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil || !strings.HasPrefix(resolved, caseDir+string(os.PathSeparator)) {
		return "", &APIError{Status: 404, Message: "Artifact not found"}
	}
	relative := filepath.ToSlash(strings.TrimPrefix(resolved, caseDir+string(os.PathSeparator)))
	if !strings.HasPrefix(relative, "report/") || !strings.HasSuffix(strings.ToLower(relative), ".pdf") {
		return "", &APIError{Status: 403, Message: "Preview is available only for PDF reports"}
	}
	info, err := os.Stat(resolved)
	if err != nil || info.IsDir() {
		return "", &APIError{Status: 404, Message: "Artifact not found"}
	}
	return resolved, nil
}

func (s *Server) reportPreview(writer http.ResponseWriter, request *http.Request) error {
	pdfPath, err := s.resolveReportPDF(request.URL.Query().Get("case_id"), request.URL.Query().Get("path"))
	if err != nil {
		return err
	}
	pageNumber := 1
	if raw := request.URL.Query().Get("page"); raw != "" {
		pageNumber, err = strconv.Atoi(raw)
		if err != nil {
			return &APIError{Status: 400, Message: "Invalid page"}
		}
	}
	ctx, cancel := context.WithTimeout(request.Context(), 60*time.Second)
	defer cancel()
	pages, err := s.legacy.renderPDFPreview(ctx, pdfPath)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	if pageNumber < 1 || pageNumber > len(pages) {
		return &APIError{Status: 404, Message: "Page not found"}
	}
	pagePath := pages[pageNumber-1]
	info, err := os.Stat(pagePath)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	file, err := os.Open(pagePath)
	if err != nil {
		return &APIError{Status: 500, Message: err.Error()}
	}
	defer file.Close()
	s.securityHeaders(writer, false)
	writer.Header().Set("Content-Type", "image/png")
	writer.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("X-Page-Count", strconv.Itoa(len(pages)))
	writer.Header().Set("X-Page-Number", strconv.Itoa(pageNumber))
	writer.WriteHeader(200)
	_, _ = io.Copy(writer, file)
	return nil
}

func (s *Server) artifact(writer http.ResponseWriter, request *http.Request) error {
	caseID := request.URL.Query().Get("case_id")
	if !validCaseID(caseID) {
		return &APIError{Status: 400, Message: "Invalid case id"}
	}
	caseDir := filepath.Join(s.legacy.Root, "cases", caseID)
	candidate := filepath.Join(caseDir, filepath.FromSlash(request.URL.Query().Get("path")))
	absolute, err := filepath.Abs(candidate)
	if err != nil || !strings.HasPrefix(absolute, caseDir+string(os.PathSeparator)) {
		return &APIError{Status: 404, Message: "Artifact not found"}
	}
	resolved, err := filepath.EvalSymlinks(absolute)
	if err != nil || !strings.HasPrefix(resolved, caseDir+string(os.PathSeparator)) {
		return &APIError{Status: 404, Message: "Artifact not found"}
	}
	absolute = resolved
	relative, err := filepath.Rel(caseDir, absolute)
	if err != nil {
		return &APIError{Status: 404, Message: "Artifact not found"}
	}
	relative = filepath.ToSlash(relative)
	allowed := strings.HasPrefix(relative, "report/") || strings.HasPrefix(relative, "artifacts/") || strings.HasPrefix(relative, "iocs/") || strings.HasPrefix(relative, "evidence/")
	if !allowed || strings.HasPrefix(relative, "samples/") {
		return &APIError{Status: 403, Message: "Access to this file type through the UI is forbidden"}
	}
	info, err := os.Stat(absolute)
	if err != nil || info.IsDir() {
		return &APIError{Status: 404, Message: "Artifact not found"}
	}
	inline := request.URL.Query().Get("inline") == "1"
	if inline && (!strings.HasPrefix(relative, "report/") || !strings.HasSuffix(strings.ToLower(relative), ".pdf")) {
		return &APIError{Status: 403, Message: "Inline preview is allowed only for PDF cards"}
	}
	s.securityHeaders(writer, inline)
	writer.Header().Set("Content-Type", mime.TypeByExtension(filepath.Ext(absolute)))
	writer.Header().Set("Content-Length", strconv.FormatInt(info.Size(), 10))
	writer.Header().Set("Cache-Control", "no-store")
	disposition := "attachment"
	if inline {
		disposition = "inline"
	}
	writer.Header().Set("Content-Disposition", fmt.Sprintf("%s; filename=artifact%s; filename*=UTF-8''%s", disposition, filepath.Ext(absolute), url.QueryEscape(filepath.Base(absolute))))
	file, err := os.Open(absolute)
	if err != nil {
		return &APIError{Status: 404, Message: "Artifact not found"}
	}
	defer file.Close()
	writer.WriteHeader(200)
	_, _ = io.Copy(writer, file)
	return nil
}

func (s *Server) authorized(request *http.Request) bool {
	token := request.Header.Get("X-Malre-Token")
	authorization := request.Header.Get("Authorization")
	if strings.HasPrefix(authorization, "Bearer ") {
		token = strings.TrimPrefix(authorization, "Bearer ")
	}
	return token != "" && token == s.token
}

func (s *Server) validHost(request *http.Request) bool {
	host := strings.ToLower(request.Host)
	return host == net.JoinHostPort(s.host, strconv.Itoa(s.port)) || host == net.JoinHostPort("127.0.0.1", strconv.Itoa(s.port)) || host == net.JoinHostPort("localhost", strconv.Itoa(s.port))
}

func (s *Server) validOrigin(request *http.Request) bool {
	origin := request.Header.Get("Origin")
	if origin == "" {
		return true
	}
	parsed, err := url.Parse(origin)
	return err == nil && parsed.Scheme == "http" && parsed.Path == "" && strings.ToLower(parsed.Host) == strings.ToLower(request.Host)
}

func (s *Server) securityHeaders(writer http.ResponseWriter, inlinePDF bool) {
	frame := "none"
	xFrame := "DENY"
	if inlinePDF {
		frame, xFrame = "self", "SAMEORIGIN"
	}
	writer.Header().Set("X-Content-Type-Options", "nosniff")
	writer.Header().Set("Referrer-Policy", "no-referrer")
	writer.Header().Set("X-Frame-Options", xFrame)
	writer.Header().Set("Cross-Origin-Opener-Policy", "same-origin")
	writer.Header().Set("Cross-Origin-Resource-Policy", "same-origin")
	writer.Header().Set("Content-Security-Policy", "default-src 'self'; script-src 'self'; style-src 'self'; connect-src 'self'; img-src 'self' data: blob:; object-src 'none'; frame-src 'self' blob:; worker-src 'none'; base-uri 'none'; form-action 'self'; frame-ancestors '"+frame+"'")
}

func (s *Server) writeJSON(writer http.ResponseWriter, status int, value any) {
	data, err := json.Marshal(value)
	if err != nil {
		s.writeError(writer, &APIError{Status: 500, Message: err.Error()})
		return
	}
	s.securityHeaders(writer, false)
	writer.Header().Set("Content-Type", "application/json; charset=utf-8")
	writer.Header().Set("Cache-Control", "no-store")
	writer.Header().Set("Content-Length", strconv.Itoa(len(data)))
	writer.WriteHeader(status)
	_, _ = writer.Write(data)
}

func (s *Server) writeError(writer http.ResponseWriter, err error) {
	var apiError *APIError
	if !errors.As(err, &apiError) {
		apiError = &APIError{Status: 400, Message: err.Error()}
	}
	s.writeJSON(writer, apiError.Status, map[string]any{"error": apiError.Message})
}

func decodeJSON(request *http.Request, target any) error {
	decoder := json.NewDecoder(io.LimitReader(request.Body, 1024*1024))
	decoder.DisallowUnknownFields()
	if err := decoder.Decode(target); err != nil {
		return &APIError{Status: 400, Message: "Invalid JSON body: " + err.Error()}
	}
	return nil
}

func safeFilename(value string) string {
	value = strings.ReplaceAll(value, "\\", "/")
	parts := strings.Split(value, "/")
	value = parts[len(parts)-1]
	var builder strings.Builder
	for _, char := range value {
		if char < 32 || char == 127 {
			builder.WriteRune('_')
		} else {
			builder.WriteRune(char)
		}
	}
	value = strings.Trim(builder.String(), " .")
	if value == "" {
		return "sample.upload"
	}
	if len(value) > 180 {
		value = value[:180]
	}
	return value
}
