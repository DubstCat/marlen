package marlen

import "time"

type Model struct {
	ID         string `json:"id"`
	ProviderID string `json:"providerID"`
	Variant    string `json:"variant,omitempty"`
}

type ModelInfo struct {
	ID           string           `json:"id"`
	ProviderID   string           `json:"providerID"`
	Name         string           `json:"name"`
	Status       string           `json:"status"`
	Variants     []string         `json:"variants"`
	Capabilities map[string]any   `json:"capabilities"`
	Limit        map[string]int64 `json:"limit"`
}

type ModelList struct {
	Models  []ModelInfo `json:"models"`
	Default *ModelInfo  `json:"default"`
}

type CaseManifest struct {
	SchemaVersion int      `json:"schema_version"`
	CaseID        string   `json:"case_id"`
	Title         string   `json:"title"`
	Analyst       string   `json:"analyst"`
	CreatedUTC    string   `json:"created_utc"`
	UpdatedUTC    string   `json:"updated_utc"`
	Status        string   `json:"status"`
	Samples       []Sample `json:"samples"`
	Safety        any      `json:"safety,omitempty"`
}

type Sample struct {
	SHA256            string           `json:"sha256"`
	SHA1              string           `json:"sha1"`
	MD5               string           `json:"md5"`
	Size              int64            `json:"size"`
	OriginalName      string           `json:"original_name"`
	StoredPath        string           `json:"stored_path"`
	AcquiredFrom      string           `json:"acquired_from,omitempty"`
	AcquiredUTC       string           `json:"acquired_utc"`
	SourceDescription string           `json:"source_description,omitempty"`
	Notes             string           `json:"notes,omitempty"`
	RegisteredBy      string           `json:"registered_by,omitempty"`
	Analyses          map[string]any   `json:"analyses"`
	DynamicRuns       []DynamicRun     `json:"dynamic_runs,omitempty"`
	AIPythonRuns      []map[string]any `json:"ai_python_runs,omitempty"`
	Verdict           string           `json:"verdict,omitempty"`
	VerdictConfidence string           `json:"verdict_confidence,omitempty"`
	VerdictNotes      string           `json:"verdict_notes,omitempty"`
	VerdictAnalyst    string           `json:"verdict_analyst,omitempty"`
}

type DynamicRun struct {
	RunID      string `json:"run_id"`
	Backend    string `json:"backend,omitempty"`
	Status     string `json:"status"`
	ResultPath string `json:"result_path"`
	CreatedUTC string `json:"created_utc,omitempty"`
}

type CaseListRecord struct {
	CaseID      string `json:"case_id"`
	Title       string `json:"title"`
	Status      string `json:"status"`
	Analyst     string `json:"analyst"`
	CreatedUTC  string `json:"created_utc"`
	UpdatedUTC  string `json:"updated_utc"`
	SampleCount int    `json:"sample_count"`
	Path        string `json:"path"`
}

type LibrarySample struct {
	CaseID              string         `json:"case_id"`
	CaseTitle           string         `json:"case_title"`
	CaseStatus          string         `json:"case_status"`
	SHA256              string         `json:"sha256"`
	OriginalName        string         `json:"original_name"`
	Size                int64          `json:"size"`
	AcquiredUTC         string         `json:"acquired_utc"`
	Verdict             string         `json:"verdict"`
	VerdictConfidence   string         `json:"verdict_confidence"`
	Analyses            map[string]any `json:"analyses"`
	DynamicRuns         []DynamicRun   `json:"dynamic_runs"`
	StaticSummary       map[string]any `json:"static_summary"`
	WorkspaceSamplePath string         `json:"workspace_sample_path"`
	ReportPaths         map[string]any `json:"report_paths"`
	WorkspaceReportPath string         `json:"workspace_report_path"`
}

type AIStreamEvent struct {
	Time string         `json:"time"`
	Type string         `json:"type"`
	Text string         `json:"text,omitempty"`
	Tool string         `json:"tool,omitempty"`
	Data map[string]any `json:"data,omitempty"`
}

type Job struct {
	ID            string          `json:"id"`
	Action        string          `json:"action"`
	Label         string          `json:"label"`
	CaseID        string          `json:"case_id"`
	SampleSHA256  string          `json:"sample_sha256"`
	SessionID     string          `json:"session_id,omitempty"`
	InboxID       string          `json:"inbox_id,omitempty"`
	State         string          `json:"state"`
	CreatedUTC    time.Time       `json:"created_utc"`
	StartedUTC    time.Time       `json:"started_utc,omitempty"`
	FinishedUTC   time.Time       `json:"finished_utc,omitempty"`
	Result        any             `json:"result"`
	Error         *JobError       `json:"error"`
	Events        []AIStreamEvent `json:"events,omitempty"`
	EventsDropped int             `json:"events_dropped,omitempty"`
}

type JobError struct {
	Type    string `json:"type"`
	Message string `json:"message"`
}

type AIResult struct {
	Verdict      string         `json:"verdict"`
	Confidence   string         `json:"confidence"`
	Reason       string         `json:"reason"`
	Summary      string         `json:"summary,omitempty"`
	Family       string         `json:"family,omitempty"`
	Limitations  []string       `json:"limitations,omitempty"`
	DeepAnalysis map[string]any `json:"deep_analysis,omitempty"`
}

type SwarmTask struct {
	ID           string `json:"id"`
	Title        string `json:"title"`
	Instructions string `json:"instructions"`
}

type SwarmMetadata struct {
	WorkerModel         Model          `json:"worker_model"`
	Tasks               []SwarmTask    `json:"tasks"`
	CoordinatorSessions []string       `json:"coordinator_sessions"`
	WorkerSessions      []string       `json:"worker_sessions"`
	TokenUsage          map[string]any `json:"token_usage,omitempty"`
}

type AIAnalysisRecord struct {
	SchemaVersion int            `json:"schema_version"`
	GeneratedUTC  time.Time      `json:"generated_utc"`
	Engine        string         `json:"engine"`
	Model         Model          `json:"model"`
	CaseID        string         `json:"case_id"`
	SampleSHA256  string         `json:"sample_sha256"`
	Result        AIResult       `json:"result"`
	RawText       string         `json:"raw_text"`
	Evidence      []string       `json:"evidence"`
	PromptSHA256  string         `json:"prompt_sha256"`
	SessionID     string         `json:"session_id,omitempty"`
	Recovery      map[string]any `json:"recovery,omitempty"`
	Swarm         *SwarmMetadata `json:"swarm,omitempty"`
}

type APIError struct {
	Status  int
	Message string
}

func (e *APIError) Error() string { return e.Message }
