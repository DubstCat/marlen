package marlen

import (
	"encoding/csv"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

func (l *Legacy) loadCase(caseID string) (*CaseManifest, error) {
	if !validCaseID(caseID) {
		return nil, errors.New("invalid case id")
	}
	data, err := os.ReadFile(filepath.Join(l.Root, "cases", caseID, "case.json"))
	if err != nil {
		return nil, err
	}
	var manifest CaseManifest
	if err := json.Unmarshal(data, &manifest); err != nil {
		return nil, err
	}
	for index := range manifest.Samples {
		if manifest.Samples[index].Analyses == nil {
			manifest.Samples[index].Analyses = make(map[string]any)
		}
	}
	return &manifest, nil
}

func (l *Legacy) saveCase(manifest *CaseManifest) error {
	manifest.UpdatedUTC = time.Now().UTC().Format(time.RFC3339)
	return writeJSONAtomic(filepath.Join(l.Root, "cases", manifest.CaseID, "case.json"), manifest)
}

func (m *CaseManifest) sample(sha string) (*Sample, error) {
	for index := range m.Samples {
		if m.Samples[index].SHA256 == sha || strings.HasPrefix(m.Samples[index].SHA256, sha) {
			return &m.Samples[index], nil
		}
	}
	return nil, fmt.Errorf("sample is not registered: %s", sha)
}

func validCaseID(value string) bool {
	if len(value) == 0 || len(value) > 64 || value == "." || value == ".." {
		return false
	}
	for index, char := range value {
		if index == 0 && !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9')) {
			return false
		}
		if !((char >= 'a' && char <= 'z') || (char >= 'A' && char <= 'Z') || (char >= '0' && char <= '9') || char == '.' || char == '_' || char == '-') {
			return false
		}
	}
	return true
}

func (l *Legacy) listCases() []CaseListRecord {
	entries, _ := os.ReadDir(filepath.Join(l.Root, "cases"))
	result := []CaseListRecord{}
	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		manifest, err := l.loadCase(entry.Name())
		if err != nil {
			continue
		}
		result = append(result, CaseListRecord{CaseID: manifest.CaseID, Title: manifest.Title, Status: manifest.Status, Analyst: manifest.Analyst, CreatedUTC: manifest.CreatedUTC, UpdatedUTC: manifest.UpdatedUTC, SampleCount: len(manifest.Samples), Path: filepath.Join(l.Root, "cases", entry.Name())})
	}
	// Status changes update UpdatedUTC, but must not reorder the analysis grid.
	sort.Slice(result, func(i, j int) bool {
		if result[i].CreatedUTC == result[j].CreatedUTC {
			return result[i].CaseID < result[j].CaseID
		}
		return result[i].CreatedUTC > result[j].CreatedUTC
	})
	return result
}

func (l *Legacy) deleteCase(caseID, confirmation string) (string, error) {
	if !validCaseID(caseID) {
		return "", errors.New("invalid case id")
	}
	if confirmation != caseID {
		return "", errors.New("confirmation does not match the analysis ID")
	}
	manifest, err := l.loadCase(caseID)
	if err != nil {
		return "", err
	}
	if manifest.CaseID != caseID {
		return "", errors.New("case_id in the manifest does not match the analysis being deleted")
	}
	casesRoot := filepath.Join(l.Root, "cases")
	caseDir := filepath.Join(casesRoot, caseID)
	relative, err := filepath.Rel(casesRoot, caseDir)
	if err != nil || relative != caseID {
		return "", errors.New("unsafe analysis deletion path")
	}
	info, err := os.Lstat(caseDir)
	if err != nil {
		return "", err
	}
	if !info.IsDir() || info.Mode()&os.ModeSymlink != 0 {
		return "", errors.New("deletion is allowed only for a regular case directory")
	}
	trashRoot := filepath.Join(l.Root, "quarantine", "deleted-cases")
	if err := os.MkdirAll(trashRoot, 0o700); err != nil {
		return "", err
	}
	destination := filepath.Join(trashRoot, caseID+"-"+randomID())
	if _, err := os.Lstat(destination); err == nil {
		return "", errors.New("the trash already contains this object; retry the operation")
	} else if !os.IsNotExist(err) {
		return "", err
	}
	if err := os.Rename(caseDir, destination); err != nil {
		return "", err
	}
	return destination, nil
}

func (l *Legacy) overview(jobs *JobManager) map[string]any {
	cases := l.listCases()
	sampleCount, dynamicCount := 0, 0
	verdicts := map[string]int{"unknown": 0, "legitimate": 0, "suspicious": 0, "malicious": 0}
	for _, record := range cases {
		manifest, err := l.loadCase(record.CaseID)
		if err != nil {
			continue
		}
		for _, sample := range manifest.Samples {
			sampleCount++
			dynamicCount += len(sample.DynamicRuns)
			verdict := sample.Verdict
			if verdict == "" {
				verdict = "unknown"
			}
			verdicts[verdict]++
		}
	}
	preflight := any(nil)
	if data, err := os.ReadFile(filepath.Join(l.Root, "config", "remnux-preflight.json")); err == nil {
		var saved map[string]any
		if json.Unmarshal(data, &saved) == nil {
			preflight = saved
		}
	}
	return map[string]any{
		"version":                   "0.4.0-go",
		"workspace":                 l.Root,
		"generated_utc":             time.Now().UTC().Format(time.RFC3339),
		"cases":                     cases,
		"metrics":                   map[string]any{"case_count": len(cases), "sample_count": sampleCount, "dynamic_runs": dynamicCount, "active_jobs": jobs.ActiveCount(""), "verdicts": verdicts},
		"doctor":                    map[string]any{"safety": map[string]any{"allow_sample_execution": false, "allow_remnux_sample_execution": true}},
		"remnux_preflight":          preflight,
		"virustotal_key_configured": virusTotalAuthKey(l.Root) != "",
		"jobs":                      jobs.List("", 20),
	}
}

func (l *Legacy) caseDetail(caseID string, jobs *JobManager) (map[string]any, error) {
	manifest, err := l.loadCase(caseID)
	if err != nil {
		return nil, err
	}
	timeline := []map[string]string{}
	path := filepath.Join(l.Root, "cases", caseID, "evidence", "timeline.csv")
	if file, openErr := os.Open(path); openErr == nil {
		records, _ := csv.NewReader(file).ReadAll()
		if len(records) > 1 {
			headers := records[0]
			for _, row := range records[1:] {
				item := map[string]string{}
				for index, header := range headers {
					if index < len(row) {
						item[header] = row[index]
					}
				}
				timeline = append(timeline, item)
			}
		}
		_ = file.Close()
	}
	return map[string]any{"case": manifest, "timeline": timeline, "jobs": jobs.List(caseID, 50), "active_job_count": jobs.ActiveCount(caseID)}, nil
}

func (l *Legacy) library() map[string]any {
	records := []LibrarySample{}
	for _, caseRecord := range l.listCases() {
		manifest, err := l.loadCase(caseRecord.CaseID)
		if err != nil {
			continue
		}
		for _, sample := range manifest.Samples {
			verdict := sample.Verdict
			if verdict == "" {
				verdict = "unknown"
			}
			confidence := sample.VerdictConfidence
			if confidence == "" {
				confidence = "low"
			}
			reportPaths := map[string]any{}
			workspaceReport := ""
			if card, ok := sample.Analyses["sample_card"].(map[string]any); ok {
				if paths, ok := card["paths"].(map[string]any); ok {
					reportPaths = paths
					if pdf, ok := paths["pdf"].(string); ok {
						workspaceReport = fmt.Sprintf("cases/%s/%s", manifest.CaseID, pdf)
					}
				}
			}
			records = append(records, LibrarySample{
				CaseID: manifest.CaseID, CaseTitle: manifest.Title, CaseStatus: manifest.Status,
				SHA256: sample.SHA256, OriginalName: sample.OriginalName, Size: sample.Size, AcquiredUTC: sample.AcquiredUTC,
				Verdict: verdict, VerdictConfidence: confidence, Analyses: sample.Analyses, DynamicRuns: sample.DynamicRuns,
				StaticSummary:       l.staticSummary(manifest.CaseID, sample.SHA256),
				WorkspaceSamplePath: fmt.Sprintf("cases/%s/%s", manifest.CaseID, sample.StoredPath),
				ReportPaths:         reportPaths, WorkspaceReportPath: workspaceReport,
			})
		}
	}
	sort.Slice(records, func(i, j int) bool { return records[i].AcquiredUTC > records[j].AcquiredUTC })
	reportCount := 0
	for _, record := range records {
		if record.WorkspaceReportPath != "" {
			reportCount++
		}
	}
	return map[string]any{"samples": records, "total": len(records), "report_count": reportCount}
}

func (l *Legacy) staticSummary(caseID, sha string) map[string]any {
	result := map[string]any{}
	staticDir := filepath.Join(l.Root, "cases", caseID, "artifacts", "static", sha)
	if data, err := os.ReadFile(filepath.Join(staticDir, "triage.json")); err == nil {
		var triage map[string]any
		if json.Unmarshal(data, &triage) == nil {
			result["file_type"] = nestedString(triage, "file_type", "detail")
			result["entropy"] = triage["entropy"]
			result["strings"] = triage["strings"]
		}
	}
	if data, err := os.ReadFile(filepath.Join(staticDir, "auto-iocs.json")); err == nil {
		var iocs map[string]any
		if json.Unmarshal(data, &iocs) == nil {
			result["ioc_candidates"] = iocs["candidate_count"]
		}
	}
	return result
}

func nestedString(values map[string]any, keys ...string) string {
	var current any = values
	for _, key := range keys {
		object, ok := current.(map[string]any)
		if !ok {
			return ""
		}
		current = object[key]
	}
	text, _ := current.(string)
	return text
}
