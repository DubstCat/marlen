package marlen

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"sync"
	"time"
)

type JobUpdate struct {
	Type  string         `json:"type"`
	Job   *Job           `json:"job"`
	Event *AIStreamEvent `json:"event,omitempty"`
}

type jobSubscriber struct {
	caseID string
	ch     chan JobUpdate
}

type JobManager struct {
	mu          sync.RWMutex
	recordMu    sync.Mutex
	jobs        map[string]*Job
	subscribers map[*jobSubscriber]struct{}
	queue       chan jobTask
	root        string
	started     sync.Once
}

type jobTask struct {
	id         string
	concurrent bool
	fn         func(*Job) (any, error)
}

func NewJobManager(root string) *JobManager {
	manager := &JobManager{jobs: make(map[string]*Job), subscribers: make(map[*jobSubscriber]struct{}), queue: make(chan jobTask, 100), root: root}
	manager.restore()
	return manager
}

func (m *JobManager) restore() {
	file, err := os.Open(filepath.Join(m.root, "logs", "go-ui-jobs.jsonl"))
	if err != nil {
		return
	}
	defer file.Close()
	scanner := bufio.NewScanner(file)
	scanner.Buffer(make([]byte, 65536), 16*1024*1024)
	for scanner.Scan() {
		var entry struct {
			Job *Job `json:"job"`
		}
		if json.Unmarshal(scanner.Bytes(), &entry) != nil || entry.Job == nil || entry.Job.ID == "" {
			continue
		}
		job := cloneJob(entry.Job)
		for _, event := range job.Events {
			job.setSessionFromEvent(event)
		}
		if job.State == "queued" || job.State == "running" {
			job.State = "failed"
			job.FinishedUTC = time.Now().UTC()
			job.Error = &JobError{Type: "server_restarted", Message: "The UI restarted before the task completed. Retry the operation with the same selected model."}
		}
		m.jobs[job.ID] = job
	}
}

func cloneJob(job *Job) *Job {
	clone := *job
	clone.Events = append([]AIStreamEvent(nil), job.Events...)
	if job.Error != nil {
		jobError := *job.Error
		clone.Error = &jobError
	}
	return &clone
}

func (j *Job) setSessionFromEvent(event AIStreamEvent) {
	if event.Data == nil {
		return
	}
	if role, _ := event.Data["analysisRole"].(string); role == "worker" {
		return
	}
	if j.SessionID == "" || event.Type == "session.bound" {
		sessionID, _ := event.Data["sessionID"].(string)
		if sessionID == "" {
			sessionID, _ = event.Data["session_id"].(string)
		}
		j.SessionID = sessionID
	}
	if inboxID, _ := event.Data["inboxID"].(string); inboxID != "" {
		j.InboxID = inboxID
	}
}

func (m *JobManager) Start() {
	m.started.Do(func() { go m.worker() })
}

func (m *JobManager) Submit(action, label, caseID, sha string, fn func(*Job) (any, error)) *Job {
	return m.submit(action, label, caseID, sha, false, fn)
}

func (m *JobManager) SubmitConcurrent(action, label, caseID, sha string, fn func(*Job) (any, error)) *Job {
	return m.submit(action, label, caseID, sha, true, fn)
}

func (m *JobManager) submit(action, label, caseID, sha string, concurrent bool, fn func(*Job) (any, error)) *Job {
	m.Start()
	job := &Job{ID: randomID(), Action: action, Label: label, CaseID: caseID, SampleSHA256: sha, State: "queued", CreatedUTC: time.Now().UTC()}
	m.mu.Lock()
	m.jobs[job.ID] = job
	snapshot := cloneJob(job)
	m.mu.Unlock()
	m.record(job.ID, "job_queued")
	m.publishState(job.ID)
	task := jobTask{id: job.ID, concurrent: concurrent, fn: fn}
	if concurrent {
		go m.run(task)
	} else {
		m.queue <- task
	}
	return snapshot
}

func (m *JobManager) worker() {
	for task := range m.queue {
		if task.concurrent {
			go m.run(task)
			continue
		}
		m.run(task)
	}
}

func (m *JobManager) run(task jobTask) {
	m.mu.Lock()
	job := m.jobs[task.id]
	job.State = "running"
	job.StartedUTC = time.Now().UTC()
	m.mu.Unlock()
	m.record(job.ID, "job_started")
	m.publishState(job.ID)
	result, err := task.fn(job)
	m.mu.Lock()
	job.FinishedUTC = time.Now().UTC()
	if err != nil {
		job.State = "failed"
		job.Error = &JobError{Type: fmt.Sprintf("%T", err), Message: err.Error()}
	} else {
		job.State = "completed"
		job.Result = result
	}
	m.mu.Unlock()
	m.record(job.ID, map[bool]string{true: "job_failed", false: "job_completed"}[err != nil])
	m.publishState(job.ID)
}

func compactEventData(value any) any {
	switch typed := value.(type) {
	case string:
		if len(typed) > 8000 {
			return typed[:8000] + "\n...[truncated by MARLEN]"
		}
		return typed
	case []any:
		result := make([]any, len(typed))
		for index, item := range typed {
			result[index] = compactEventData(item)
		}
		return result
	case map[string]any:
		result := make(map[string]any, len(typed))
		for key, item := range typed {
			result[key] = compactEventData(item)
		}
		return result
	default:
		return value
	}
}

func (m *JobManager) AddEvent(id string, event AIStreamEvent) {
	durable := event.Type == "session.bound" || event.Type == "session.accepted" || event.Type == "session.user"
	m.mu.Lock()
	job := m.jobs[id]
	if job == nil {
		m.mu.Unlock()
		return
	}
	job.setSessionFromEvent(event)
	if len(event.Text) > 4000 {
		event.Text = event.Text[:4000]
	}
	event.Data = compactEventData(event.Data).(map[string]any)
	if len(job.Events) >= 500 {
		job.EventsDropped++
		copy(job.Events, job.Events[len(job.Events)-499:])
		job.Events = job.Events[:499]
	}
	job.Events = append(job.Events, event)
	m.mu.Unlock()
	m.publishEvent(id, event)
	if durable {
		m.record(id, "job_control")
	}
}

func (m *JobManager) Subscribe(caseID string) (<-chan JobUpdate, func()) {
	subscriber := &jobSubscriber{caseID: caseID, ch: make(chan JobUpdate, 256)}
	m.mu.Lock()
	m.subscribers[subscriber] = struct{}{}
	m.mu.Unlock()
	var once sync.Once
	return subscriber.ch, func() {
		once.Do(func() {
			m.mu.Lock()
			if _, exists := m.subscribers[subscriber]; exists {
				delete(m.subscribers, subscriber)
				close(subscriber.ch)
			}
			m.mu.Unlock()
		})
	}
}

func (m *JobManager) publish(caseID string, update JobUpdate) {
	m.mu.RLock()
	defer m.mu.RUnlock()
	for subscriber := range m.subscribers {
		if subscriber.caseID != "" && subscriber.caseID != caseID {
			continue
		}
		select {
		case subscriber.ch <- update:
		default:
			select {
			case <-subscriber.ch:
			default:
			}
			select {
			case subscriber.ch <- JobUpdate{Type: "resync"}:
			default:
			}
		}
	}
}

func (m *JobManager) publishState(id string) {
	job := m.Get(id)
	if job != nil {
		m.publish(job.CaseID, JobUpdate{Type: "state", Job: job})
	}
}

func (m *JobManager) publishEvent(id string, event AIStreamEvent) {
	job := m.Get(id)
	if job != nil {
		job.Events = nil
		m.publish(job.CaseID, JobUpdate{Type: "event", Job: job, Event: &event})
	}
}

func (m *JobManager) Get(id string) *Job {
	m.mu.RLock()
	defer m.mu.RUnlock()
	if job, ok := m.jobs[id]; ok {
		return cloneJob(job)
	}
	return nil
}

func (m *JobManager) List(caseID string, limit int) []*Job {
	m.mu.RLock()
	result := make([]*Job, 0, len(m.jobs))
	for _, job := range m.jobs {
		if caseID == "" || job.CaseID == caseID {
			result = append(result, cloneJob(job))
		}
	}
	m.mu.RUnlock()
	sort.Slice(result, func(i, j int) bool { return result[i].CreatedUTC.After(result[j].CreatedUTC) })
	if limit > 0 && len(result) > limit {
		result = result[:limit]
	}
	return result
}

func (m *JobManager) AISession(caseID, sha string) string {
	m.mu.RLock()
	defer m.mu.RUnlock()
	var latest *Job
	for _, job := range m.jobs {
		if job.CaseID != caseID || job.SampleSHA256 != sha || job.SessionID == "" {
			continue
		}
		if job.Action != "pipeline" && job.Action != "chat" && job.Action != "card" && job.Action != "dynamic" {
			continue
		}
		if latest == nil || job.CreatedUTC.After(latest.CreatedUTC) {
			latest = job
		}
	}
	if latest == nil {
		return ""
	}
	return latest.SessionID
}

func (m *JobManager) TrySubmitChat(caseID, sha, sessionID, message string, fn func(*Job) (any, error)) (*Job, error) {
	m.Start()
	m.mu.Lock()
	for _, existing := range m.jobs {
		if existing.Action == "chat" && existing.CaseID == caseID && existing.SampleSHA256 == sha && (existing.State == "queued" || existing.State == "running") {
			m.mu.Unlock()
			return nil, fmt.Errorf("the previous message is still being processed")
		}
	}
	job := &Job{ID: randomID(), Action: "chat", Label: "AI chat " + sha[:min(12, len(sha))], CaseID: caseID, SampleSHA256: sha, SessionID: sessionID, State: "queued", CreatedUTC: time.Now().UTC()}
	job.Events = []AIStreamEvent{{Time: time.Now().UTC().Format(time.RFC3339), Type: "session.user", Text: message, Data: map[string]any{"sessionID": sessionID}}}
	m.jobs[job.ID] = job
	snapshot := cloneJob(job)
	m.mu.Unlock()
	m.record(job.ID, "job_queued")
	m.publishState(job.ID)
	go m.run(jobTask{id: job.ID, concurrent: true, fn: fn})
	return snapshot, nil
}

func (m *JobManager) ActiveCount(caseID string) int {
	m.mu.RLock()
	defer m.mu.RUnlock()
	count := 0
	for _, job := range m.jobs {
		if (caseID == "" || job.CaseID == caseID) && (job.State == "queued" || job.State == "running") {
			count++
		}
	}
	return count
}

func (m *JobManager) record(id, event string) {
	m.mu.RLock()
	job := m.jobs[id]
	if job == nil {
		m.mu.RUnlock()
		return
	}
	snapshot := cloneJob(job)
	m.mu.RUnlock()
	m.recordMu.Lock()
	defer m.recordMu.Unlock()
	line := map[string]any{"timestamp_utc": time.Now().UTC().Format(time.RFC3339), "event": event, "job": snapshot}
	data, _ := json.Marshal(line)
	_ = os.MkdirAll(filepath.Join(m.root, "logs"), 0o755)
	file, err := os.OpenFile(filepath.Join(m.root, "logs", "go-ui-jobs.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = file.Write(append(data, '\n'))
		_ = file.Close()
	}
}

func randomID() string {
	buffer := make([]byte, 10)
	if _, err := rand.Read(buffer); err != nil {
		return fmt.Sprintf("%d", time.Now().UnixNano())
	}
	return hex.EncodeToString(buffer)
}
