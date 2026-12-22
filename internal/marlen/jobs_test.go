package marlen

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func TestJobManagerRestoresEventsAndInterruptsStaleJobs(t *testing.T) {
	root := t.TempDir()
	if err := os.MkdirAll(filepath.Join(root, "logs"), 0o755); err != nil {
		t.Fatal(err)
	}
	now := time.Now().UTC()
	completed := &Job{
		ID: "completed-job", Action: "pipeline", CaseID: "CASE-001", SampleSHA256: "abc",
		State: "completed", CreatedUTC: now, StartedUTC: now, FinishedUTC: now,
		Events: []AIStreamEvent{{Type: "session.reasoning.delta", Text: "reasoning", Data: map[string]any{"sessionID": "ses_test"}}},
	}
	stale := &Job{ID: "stale-job", Action: "pipeline", State: "running", CreatedUTC: now, StartedUTC: now}
	var log []byte
	for _, job := range []*Job{completed, stale} {
		line, err := json.Marshal(map[string]any{"event": "test", "job": job})
		if err != nil {
			t.Fatal(err)
		}
		log = append(log, line...)
		log = append(log, '\n')
	}
	if err := os.WriteFile(filepath.Join(root, "logs", "go-ui-jobs.jsonl"), log, 0o600); err != nil {
		t.Fatal(err)
	}

	manager := NewJobManager(root)
	restored := manager.Get("completed-job")
	if restored == nil || len(restored.Events) != 1 || restored.Events[0].Text != "reasoning" || restored.SessionID != "ses_test" {
		t.Fatalf("completed job events were not restored: %+v", restored)
	}
	restored.Events[0].Text = "changed copy"
	if got := manager.Get("completed-job").Events[0].Text; got != "reasoning" {
		t.Fatalf("job event clone aliases internal storage: %q", got)
	}
	interrupted := manager.Get("stale-job")
	if interrupted == nil || interrupted.State != "failed" || interrupted.Error == nil || interrupted.Error.Type != "server_restarted" {
		t.Fatalf("stale job was not interrupted explicitly: %+v", interrupted)
	}
}

func TestJobStreamDeliversIncrementalEvents(t *testing.T) {
	manager := NewJobManager(t.TempDir())
	updates, cancel := manager.Subscribe("CASE-001")
	defer cancel()
	release := make(chan struct{})
	job := manager.Submit("pipeline", "pipeline", "CASE-001", "abc", func(*Job) (any, error) {
		<-release
		return nil, nil
	})
	manager.AddEvent(job.ID, AIStreamEvent{Type: "session.reasoning.delta", Text: "live"})
	deadline := time.After(2 * time.Second)
	for {
		select {
		case update := <-updates:
			if update.Type == "event" {
				if update.Event == nil || update.Event.Text != "live" || update.Job.Events != nil {
					t.Fatalf("unexpected incremental update: %+v", update)
				}
				close(release)
				waitForJobState(t, manager, job.ID, "completed")
				return
			}
		case <-deadline:
			close(release)
			t.Fatal("stream event was not delivered")
		}
	}
}

func TestTrySubmitChatIsAtomicAndRebindsLegacySession(t *testing.T) {
	manager := NewJobManager(t.TempDir())
	release := make(chan struct{})
	finished := make(chan struct{})
	job, err := manager.TrySubmitChat("CASE-001", "abc", "ses_old", "question", func(*Job) (any, error) {
		<-release
		close(finished)
		return nil, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if job.SessionID != "ses_old" || len(job.Events) != 1 || job.Events[0].Type != "session.user" {
		t.Fatalf("unexpected initial chat state: %+v", job)
	}
	if _, err := manager.TrySubmitChat("CASE-001", "abc", "ses_old", "duplicate", func(*Job) (any, error) { return nil, nil }); err == nil {
		t.Fatal("duplicate active chat was accepted")
	}
	manager.AddEvent(job.ID, AIStreamEvent{Type: "session.bound", Data: map[string]any{"sessionID": "ses_new", "replacesSessionID": "ses_old"}})
	if got := manager.Get(job.ID).SessionID; got != "ses_new" {
		t.Fatalf("legacy session was not rebound: %q", got)
	}
	close(release)
	select {
	case <-finished:
		waitForJobState(t, manager, job.ID, "completed")
	case <-time.After(2 * time.Second):
		t.Fatal("chat did not finish")
	}
}

func TestConcurrentChatRunsWhilePipelineIsBlocked(t *testing.T) {
	root := t.TempDir()
	manager := NewJobManager(root)
	started := make(chan struct{})
	release := make(chan struct{})
	finished := make(chan struct{})
	job := manager.Submit("pipeline", "pipeline", "CASE-001", "abc", func(*Job) (any, error) {
		close(started)
		<-release
		close(finished)
		return nil, nil
	})
	select {
	case <-started:
	case <-time.After(2 * time.Second):
		t.Fatal("pipeline did not start")
	}
	chatRan := make(chan struct{})
	chatJob := manager.SubmitConcurrent("chat", "chat", "CASE-001", "abc", func(*Job) (any, error) {
		close(chatRan)
		return nil, nil
	})
	select {
	case <-chatRan:
	case <-time.After(2 * time.Second):
		close(release)
		t.Fatal("chat was blocked by the pipeline")
	}
	close(release)
	select {
	case <-finished:
		waitForJobState(t, manager, job.ID, "completed")
		waitForJobState(t, manager, chatJob.ID, "completed")
		waitForJobRecord(t, root, job.ID)
		waitForJobRecord(t, root, chatJob.ID)
	case <-time.After(2 * time.Second):
		t.Fatal("pipeline did not finish")
	}
}

func TestSessionBindingIgnoresSwarmWorkers(t *testing.T) {
	job := &Job{}
	job.setSessionFromEvent(AIStreamEvent{Type: "session.bound", Data: map[string]any{"sessionID": "ses_coordinator", "analysisRole": "coordinator"}})
	job.setSessionFromEvent(AIStreamEvent{Type: "session.bound", Data: map[string]any{"sessionID": "ses_worker", "analysisRole": "worker"}})
	if job.SessionID != "ses_coordinator" {
		t.Fatalf("worker replaced coordinator session: %s", job.SessionID)
	}
	job.setSessionFromEvent(AIStreamEvent{Type: "session.bound", Data: map[string]any{"sessionID": "ses_review", "analysisRole": "coordinator"}})
	if job.SessionID != "ses_review" {
		t.Fatalf("coordinator review was not bound: %s", job.SessionID)
	}
}

func TestAddEventBoundsLargeDataStrings(t *testing.T) {
	manager := NewJobManager(t.TempDir())
	job := manager.Submit("pipeline", "synthetic", "CASE-LARGE-EVENT", "", func(job *Job) (any, error) { return nil, nil })
	waitForJobState(t, manager, job.ID, "completed")
	large := strings.Repeat("x", 12000)
	manager.AddEvent(job.ID, AIStreamEvent{Type: "session.tool.success", Data: map[string]any{"output": large, "nested": []any{large}}})
	stored := manager.Get(job.ID).Events[0].Data
	output, _ := stored["output"].(string)
	if len(output) > 8100 || !strings.HasSuffix(output, "MARLEN]") {
		t.Fatalf("large event data was not bounded: %d", len(output))
	}
	nested, _ := stored["nested"].([]any)
	if nested[0].(string) != output {
		t.Fatal("nested strings were not bounded consistently")
	}
}

func TestAddEventKeepsLatestTerminalEvents(t *testing.T) {
	manager := NewJobManager(t.TempDir())
	job := manager.Submit("pipeline", "synthetic", "CASE-EVENTS", "", func(job *Job) (any, error) { return nil, nil })
	waitForJobState(t, manager, job.ID, "completed")
	for index := 0; index < 599; index++ {
		manager.AddEvent(job.ID, AIStreamEvent{Type: "session.text.delta", Text: "delta"})
	}
	manager.AddEvent(job.ID, AIStreamEvent{Type: "session.execution.succeeded"})
	manager.AddEvent(job.ID, AIStreamEvent{Type: "analysis.report.completed"})
	stored := manager.Get(job.ID)
	if len(stored.Events) != 500 || stored.EventsDropped != 101 {
		t.Fatalf("unexpected retention: events=%d dropped=%d", len(stored.Events), stored.EventsDropped)
	}
	if stored.Events[len(stored.Events)-1].Type != "analysis.report.completed" || stored.Events[len(stored.Events)-2].Type != "session.execution.succeeded" {
		t.Fatalf("terminal events were lost: %+v", stored.Events[len(stored.Events)-2:])
	}
}

func waitForJobRecord(t *testing.T, root, id string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		data, err := os.ReadFile(filepath.Join(root, "logs", "go-ui-jobs.jsonl"))
		if err == nil {
			for _, line := range strings.Split(string(data), "\n") {
				var record struct {
					Event string `json:"event"`
					Job   *Job   `json:"job"`
				}
				if json.Unmarshal([]byte(line), &record) == nil && record.Event == "job_completed" && record.Job != nil && record.Job.ID == id {
					return
				}
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job %s completion was not durably recorded", id)
}

func waitForJobState(t *testing.T, manager *JobManager, id, state string) {
	t.Helper()
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if job := manager.Get(id); job != nil && job.State == state {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatalf("job %s did not reach state %s", id, state)
}
