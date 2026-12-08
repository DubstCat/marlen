package marlen

import (
	"encoding/json"
	"os"
	"path/filepath"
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
	manager := NewJobManager(t.TempDir())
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
	manager.SubmitConcurrent("chat", "chat", "CASE-001", "abc", func(*Job) (any, error) {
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
	case <-time.After(2 * time.Second):
		t.Fatal("pipeline did not finish")
	}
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
