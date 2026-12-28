package webhook

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha1" //nolint:gosec // builds the sha1= signature GitHub's legacy header carries, to prove it is refused
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ghwebhook "github.com/depthmark/go-ghkit/webhook"

	"github.com/depthmark/ci-logbook/internal/policy"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/runner"
	"github.com/depthmark/ci-logbook/internal/telemetry/telemetrytest"
)

const (
	currentSecret = "current-secret-for-tests"
	nextSecret    = "next-secret-for-tests"
	deliveryID    = "72d3162e-cc78-11e3-81ab-4c9367dc0958"
	// maxBodyBytes is the 1 MiB cap task 0001 chose.
	maxBodyBytes = 1 << 20
)

const testPolicy = `apiVersion: logbook/v1
kind: CapturePolicy
rules:
  - name: arc-raw
    enforced: true
    match:
      runner.class: arc
    capture: { mode: raw, class: ops }
  - name: default
    capture: { mode: metadata }
`

// fakeQueue records jobs, or fails every Enqueue with err.
type fakeQueue struct {
	mu   sync.Mutex
	jobs []queue.Job
	err  error
}

func (q *fakeQueue) Enqueue(_ context.Context, j queue.Job) error {
	q.mu.Lock()
	defer q.mu.Unlock()
	if q.err != nil {
		return q.err
	}
	q.jobs = append(q.jobs, j)
	return nil
}

func (q *fakeQueue) queued() []queue.Job {
	q.mu.Lock()
	defer q.mu.Unlock()
	return slices.Clone(q.jobs)
}

type fixture struct {
	handler http.Handler
	queue   *fakeQueue
	logs    *bytes.Buffer
	policy  *policy.Policy
}

func newFixture(t *testing.T, q *fakeQueue) fixture {
	t.Helper()
	verifier, err := ghwebhook.NewVerifier(maxBodyBytes, []byte(currentSecret), []byte(nextSecret))
	if err != nil {
		t.Fatalf("NewVerifier: %v", err)
	}
	classifier, err := runner.NewClassifier([]runner.Mapping{{Class: "arc", Labels: []string{"arc-*"}}})
	if err != nil {
		t.Fatalf("NewClassifier: %v", err)
	}
	p, err := policy.Parse([]byte(testPolicy), classifier.Classes())
	if err != nil {
		t.Fatalf("policy.Parse: %v", err)
	}
	logs := &bytes.Buffer{}
	h, err := New(Config{
		Verifier:   verifier,
		Classifier: classifier,
		Policy:     p,
		Queue:      q,
		Logger:     slog.New(slog.NewJSONHandler(logs, &slog.HandlerOptions{Level: slog.LevelDebug})),
	})
	if err != nil {
		t.Fatalf("New: %v", err)
	}
	t.Cleanup(func() { telemetrytest.CheckLines(t, logs.String()) })
	return fixture{handler: h, queue: q, logs: logs, policy: p}
}

// completedPayload returns the recorded ARC delivery, changed by edit.
func completedPayload(t *testing.T, edit func(map[string]any)) []byte {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "workflow_job_completed.json"))
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	if edit == nil {
		return data
	}
	var doc map[string]any
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("decoding fixture: %v", err)
	}
	edit(doc)
	out, err := json.Marshal(doc)
	if err != nil {
		t.Fatalf("encoding fixture: %v", err)
	}
	return out
}

func sign256(secret string, body []byte) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	return "sha256=" + hex.EncodeToString(mac.Sum(nil))
}

func sign1(secret string, body []byte) string {
	mac := hmac.New(sha1.New, []byte(secret))
	mac.Write(body)
	return "sha1=" + hex.EncodeToString(mac.Sum(nil))
}

type delivery struct {
	method      string
	event       string
	id          string
	contentType string
	body        []byte
	headers     map[string]string
}

func (d delivery) request(t *testing.T) *http.Request {
	t.Helper()
	method := d.method
	if method == "" {
		method = http.MethodPost
	}
	r := httptest.NewRequestWithContext(t.Context(), method, "/webhook", bytes.NewReader(d.body))
	r.Header.Set("Content-Type", d.contentType)
	r.Header.Set("X-GitHub-Event", d.event)
	r.Header.Set("X-GitHub-Delivery", d.id)
	for k, v := range d.headers {
		r.Header.Set(k, v)
	}
	return r
}

// signed returns a workflow_job delivery of body signed with secret.
func signed(event string, body []byte, secret string) delivery {
	return delivery{
		event:       event,
		id:          deliveryID,
		contentType: "application/json",
		body:        body,
		headers:     map[string]string{"X-Hub-Signature-256": sign256(secret, body)},
	}
}

type response struct {
	status int
	header http.Header
	body   map[string]string
}

func serve(t *testing.T, h http.Handler, d delivery) response {
	t.Helper()
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, d.request(t))
	res := response{status: rec.Code, header: rec.Header()}
	if raw := rec.Body.Bytes(); len(raw) > 0 {
		if err := json.Unmarshal(raw, &res.body); err != nil {
			t.Fatalf("response body %q is not JSON: %v", raw, err)
		}
	}
	return res
}

// logLines decodes every JSON log line the handler wrote.
func logLines(t *testing.T, buf *bytes.Buffer) []map[string]any {
	t.Helper()
	var lines []map[string]any
	dec := json.NewDecoder(bytes.NewReader(buf.Bytes()))
	for {
		var line map[string]any
		if err := dec.Decode(&line); errors.Is(err, io.EOF) {
			return lines
		} else if err != nil {
			t.Fatalf("log line is not JSON: %v", err)
		}
		lines = append(lines, line)
	}
}

func findLog(t *testing.T, buf *bytes.Buffer, msg string) map[string]any {
	t.Helper()
	for _, line := range logLines(t, buf) {
		if line["msg"] == msg {
			return line
		}
	}
	t.Fatalf("no %q log line in:\n%s", msg, buf)
	return nil
}

func TestWebhook_QueuesCompletedJob(t *testing.T) {
	tests := []struct {
		name       string
		secret     string
		wantSecret string
	}{
		{name: "current secret", secret: currentSecret, wantSecret: "current"},
		{name: "next secret", secret: nextSecret, wantSecret: "next"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, &fakeQueue{})
			res := serve(t, f.handler, signed("workflow_job", completedPayload(t, nil), tt.secret))
			if res.status != http.StatusAccepted || res.body["status"] != StatusQueued || len(res.body["trace_id"]) != 32 {
				t.Fatalf("got %d %v, want 202 queued with a trace_id", res.status, res.body)
			}
			jobs := f.queue.queued()
			if len(jobs) != 1 {
				t.Fatalf("got %d jobs queued, want 1", len(jobs))
			}
			want := queue.Job{
				DeliveryID: deliveryID, InstallationID: 61234567, OwnerID: 38302899, RepoID: 186853002,
				Owner: "octo-org", Repo: "octo-repo", RunID: 9876543210, RunAttempt: 1, JobID: 30004,
				HeadSHA: "3484a3fb816e0859fd6e1cea078d76385ff50625", JobName: "build", Visibility: "private",
				JobURL:      "https://github.com/octo-org/octo-repo/actions/runs/9876543210/job/30004",
				RunnerClass: "arc", Mode: "raw", Class: "ops", Rules: []string{"arc-raw", "default"}, Rule: "arc-raw",
				PolicySHA256: f.policy.SHA256(),
			}
			got := jobs[0]
			if got.TraceID != res.body["trace_id"] || time.Since(got.ReceivedAt) > time.Minute {
				t.Errorf("got trace ID %q and time %s, want %q, which GitHub was given, and now", got.TraceID, got.ReceivedAt, res.body["trace_id"])
			}
			got.TraceID, got.ReceivedAt = "", time.Time{}
			if !reflect.DeepEqual(got, want) {
				t.Fatalf("got job %+v, want %+v", got, want)
			}

			line := findLog(t, f.logs, "capture decided")
			for key, value := range map[string]any{
				"job_id": float64(30004), "runner_class": "arc", "mode": "raw", "class": "ops",
				"policy_sha256": f.policy.SHA256(), "secret": tt.wantSecret, "trace_id": res.body["trace_id"],
				"delivery_id": deliveryID,
			} {
				if line[key] != value {
					t.Errorf("log %s: got %v, want %v", key, line[key], value)
				}
			}
			if rules, _ := line["rules"].([]any); len(rules) != 2 || rules[0] != "arc-raw" {
				t.Errorf("log rules: got %v, want [arc-raw default]", line["rules"])
			}
		})
	}
}

func TestWebhook_AlertFieldsItCannotUseAreDropped(t *testing.T) {
	job := func(field string, value any) func(map[string]any) {
		return func(p map[string]any) { p["workflow_job"].(map[string]any)[field] = value }
	}
	repo := func(field string, value any) func(map[string]any) {
		return func(p map[string]any) { p["repository"].(map[string]any)[field] = value }
	}
	tests := []struct {
		name   string
		change func(map[string]any)
		get    func(queue.Job) string
		want   string
	}{
		{name: "a SHA-256 commit", change: job("head_sha", strings.Repeat("a", 64)), get: func(j queue.Job) string { return j.HeadSHA }, want: strings.Repeat("a", 64)},
		{name: "a commit that is a path", change: job("head_sha", "../../x"), get: func(j queue.Job) string { return j.HeadSHA }},
		{name: "a long job name", change: job("name", strings.Repeat("é", 200)), get: func(j queue.Job) string { return j.JobName }, want: strings.Repeat("é", 50)},
		{name: "a link that is not https", change: job("html_url", "javascript:alert(1)"), get: func(j queue.Job) string { return j.JobURL }},
		{name: "a link that closes its Markdown", change: job("html_url", "https://github.com/x) [y](https://evil.example.com"), get: func(j queue.Job) string { return j.JobURL }},
		{name: "a public repository", change: repo("visibility", "public"), get: func(j queue.Job) string { return j.Visibility }, want: "public"},
		{name: "a visibility nobody knows", change: repo("visibility", "secret"), get: func(j queue.Job) string { return j.Visibility }},
		{name: "no visibility", change: func(p map[string]any) { delete(p["repository"].(map[string]any), "visibility") }, get: func(j queue.Job) string { return j.Visibility }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, &fakeQueue{})
			if res := serve(t, f.handler, signed("workflow_job", completedPayload(t, tt.change), currentSecret)); res.status != http.StatusAccepted {
				t.Fatalf("got %d, want 202: the job's log is still captured", res.status)
			}
			if got := tt.get(f.queue.queued()[0]); got != tt.want {
				t.Errorf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestWebhook_ATraceparentIsIgnored(t *testing.T) {
	const theirs = "4bf92f3577b34da6a3ce929d0e0e4736"
	f := newFixture(t, &fakeQueue{})
	req := signed("workflow_job", completedPayload(t, nil), currentSecret)
	req.headers["Traceparent"] = "00-" + theirs + "-00f067aa0ba902b7-01"
	if res := serve(t, f.handler, req); res.status != http.StatusAccepted || res.body["trace_id"] == theirs {
		t.Errorf("got %d %v, want 202 and a trace_id of logbook's own", res.status, res.body)
	}
	if got := f.queue.queued()[0].TraceID; got == theirs || got == "" {
		t.Errorf("got trace ID %q on the job, want logbook's own", got)
	}
}

func TestWebhook_RefusesBeforeReadingThePayload(t *testing.T) {
	body := completedPayload(t, nil)
	oversize := append(bytes.Repeat([]byte(" "), maxBodyBytes), body...)
	form := []byte("payload=" + string(body))
	tests := []struct {
		name       string
		delivery   delivery
		wantStatus int
		wantCode   string
	}{
		{
			name:       "missing signature",
			delivery:   delivery{event: "workflow_job", id: deliveryID, contentType: "application/json", body: body},
			wantStatus: http.StatusUnauthorized, wantCode: CodeInvalidSignature,
		},
		{
			name:       "malformed signature",
			delivery:   withHeader(signed("workflow_job", body, currentSecret), "X-Hub-Signature-256", "sha256=not-hex"),
			wantStatus: http.StatusUnauthorized, wantCode: CodeInvalidSignature,
		},
		{
			name:       "wrong secret",
			delivery:   signed("workflow_job", body, "another-secret"),
			wantStatus: http.StatusUnauthorized, wantCode: CodeInvalidSignature,
		},
		{
			name:       "sha1 signature in the sha256 header",
			delivery:   withHeader(signed("workflow_job", body, currentSecret), "X-Hub-Signature-256", sign1(currentSecret, body)),
			wantStatus: http.StatusUnauthorized, wantCode: CodeInvalidSignature,
		},
		{
			name: "legacy sha1 header alone",
			delivery: delivery{event: "workflow_job", id: deliveryID, contentType: "application/json", body: body,
				headers: map[string]string{"X-Hub-Signature": sign1(currentSecret, body)}},
			wantStatus: http.StatusUnauthorized, wantCode: CodeInvalidSignature,
		},
		{
			name:       "body over the cap",
			delivery:   signed("workflow_job", oversize, currentSecret),
			wantStatus: http.StatusRequestEntityTooLarge, wantCode: CodeBodyTooLarge,
		},
		{
			name:       "form-encoded body",
			delivery:   withContentType(signed("workflow_job", form, currentSecret), "application/x-www-form-urlencoded"),
			wantStatus: http.StatusUnsupportedMediaType, wantCode: CodeUnsupportedType,
		},
		{
			name:       "malformed delivery ID",
			delivery:   withID(signed("workflow_job", body, currentSecret), "not a delivery id\n"),
			wantStatus: http.StatusBadRequest, wantCode: CodeMalformedDelivery,
		},
		{
			name:       "GET",
			delivery:   delivery{method: http.MethodGet, event: "workflow_job", id: deliveryID},
			wantStatus: http.StatusMethodNotAllowed, wantCode: CodeMethodNotAllowed,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, &fakeQueue{})
			res := serve(t, f.handler, tt.delivery)
			if res.status != tt.wantStatus || res.body["code"] != tt.wantCode || len(res.body["trace_id"]) != 32 {
				t.Fatalf("got %d %v, want %d with code %q and a trace_id", res.status, res.body, tt.wantStatus, tt.wantCode)
			}
			if res.body["message"] != http.StatusText(tt.wantStatus) {
				t.Fatalf("got message %q, want the generic %q", res.body["message"], http.StatusText(tt.wantStatus))
			}
			if n := len(f.queue.queued()); n != 0 {
				t.Fatalf("got %d jobs queued, want 0", n)
			}
			line := findLog(t, f.logs, "webhook refused")
			if line["trace_id"] != res.body["trace_id"] || line["error"] == nil {
				t.Fatalf("got log %v, want the trace_id and the reason", line)
			}
			if tt.wantStatus == http.StatusMethodNotAllowed && res.header.Get("Allow") != http.MethodPost {
				t.Fatalf("got Allow %q, want POST", res.header.Get("Allow"))
			}
		})
	}
}

func TestWebhook_PingAnswered200(t *testing.T) {
	f := newFixture(t, &fakeQueue{})
	res := serve(t, f.handler, signed("ping", []byte(`{"zen":"Keep it logically awesome.","hook_id":1}`), currentSecret))
	if res.status != http.StatusOK {
		t.Fatalf("got %d, want 200", res.status)
	}
	if n := len(f.queue.queued()); n != 0 {
		t.Fatalf("got %d jobs queued, want 0", n)
	}
}

func TestWebhook_OtherEventsAndActionsIgnored(t *testing.T) {
	tests := []struct {
		name  string
		event string
		body  []byte
	}{
		{name: "push event", event: "push", body: []byte(`{"ref":"refs/heads/main"}`)},
		{name: "workflow_run event", event: "workflow_run", body: []byte(`{"action":"completed","workflow_run":{"id":1}}`)},
		{name: "queued action", event: "workflow_job", body: completedPayload(t, func(d map[string]any) { d["action"] = "queued" })},
		{name: "in_progress action", event: "workflow_job", body: completedPayload(t, func(d map[string]any) { d["action"] = "in_progress" })},
		{name: "waiting action", event: "workflow_job", body: completedPayload(t, func(d map[string]any) { d["action"] = "waiting" })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, &fakeQueue{})
			res := serve(t, f.handler, signed(tt.event, tt.body, currentSecret))
			if res.status != http.StatusAccepted || res.body["status"] != StatusIgnored || len(res.body["trace_id"]) != 32 {
				t.Fatalf("got %d %v, want 202 ignored", res.status, res.body)
			}
			if n := len(f.queue.queued()); n != 0 {
				t.Fatalf("got %d jobs queued, want 0", n)
			}
		})
	}
}

func TestWebhook_RefusesSignedPayloadItCannotUse(t *testing.T) {
	tests := []struct {
		name string
		body []byte
	}{
		{
			// GitHub signs the payload, not the event name.
			name: "workflow_run payload replayed as workflow_job",
			body: completedPayload(t, func(d map[string]any) { d["workflow_run"] = d["workflow_job"]; delete(d, "workflow_job") }),
		},
		{name: "not JSON", body: []byte(`{"action":`)},
		{name: "no installation", body: completedPayload(t, func(d map[string]any) { delete(d, "installation") })},
		{name: "no job ID", body: completedPayload(t, func(d map[string]any) { delete(d["workflow_job"].(map[string]any), "id") })},
		{name: "no run attempt", body: completedPayload(t, func(d map[string]any) { delete(d["workflow_job"].(map[string]any), "run_attempt") })},
		{name: "no repository", body: completedPayload(t, func(d map[string]any) { delete(d, "repository") })},
		{
			name: "owner with a slash",
			body: completedPayload(t, func(d map[string]any) {
				d["repository"].(map[string]any)["owner"].(map[string]any)["login"] = "octo-org/../other"
			}),
		},
		{name: "repository named ..", body: completedPayload(t, func(d map[string]any) { d["repository"].(map[string]any)["name"] = ".." })},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, &fakeQueue{})
			res := serve(t, f.handler, signed("workflow_job", tt.body, currentSecret))
			if res.status != http.StatusBadRequest || res.body["code"] != CodeMalformedPayload {
				t.Fatalf("got %d %v, want 400 %s", res.status, res.body, CodeMalformedPayload)
			}
			if n := len(f.queue.queued()); n != 0 {
				t.Fatalf("got %d jobs queued, want 0", n)
			}
			if line := findLog(t, f.logs, "webhook payload refused"); line["trace_id"] != res.body["trace_id"] {
				t.Fatalf("got log %v, want trace_id %v", line, res.body["trace_id"])
			}
		})
	}
}

func TestWebhook_QueueRefusal503(t *testing.T) {
	tests := []struct {
		name     string
		err      error
		wantCode string
	}{
		{name: "full", err: queue.ErrFull, wantCode: CodeQueueFull},
		{name: "unavailable", err: context.Canceled, wantCode: CodeQueueUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := newFixture(t, &fakeQueue{err: tt.err})
			res := serve(t, f.handler, signed("workflow_job", completedPayload(t, nil), currentSecret))
			if res.status != http.StatusServiceUnavailable || res.body["code"] != tt.wantCode {
				t.Fatalf("got %d %v, want 503 %s", res.status, res.body, tt.wantCode)
			}
			if line := findLog(t, f.logs, "capture not queued"); line["job_id"] != float64(30004) {
				t.Fatalf("got log %v, want the job", line)
			}
		})
	}
}

func TestWebhook_NoSecretInLogsOrResponses(t *testing.T) {
	f := newFixture(t, &fakeQueue{})
	body := completedPayload(t, nil)
	rec := httptest.NewRecorder()
	f.handler.ServeHTTP(rec, signed("workflow_job", body, currentSecret).request(t))
	rec2 := httptest.NewRecorder()
	f.handler.ServeHTTP(rec2, signed("workflow_job", body, "wrong").request(t))
	all := f.logs.String() + rec.Body.String() + rec2.Body.String()
	for _, secret := range []string{currentSecret, nextSecret, sign256(currentSecret, body)} {
		if strings.Contains(all, secret) {
			t.Fatalf("a secret or a signature reached a log or a response:\n%s", all)
		}
	}
}

func TestNew_Rejected(t *testing.T) {
	verifier, err := ghwebhook.NewVerifier(maxBodyBytes, []byte(currentSecret))
	if err != nil {
		t.Fatal(err)
	}
	classifier, err := runner.NewClassifier(nil)
	if err != nil {
		t.Fatal(err)
	}
	p, err := policy.Parse([]byte(testPolicy), []string{"arc"})
	if err != nil {
		t.Fatal(err)
	}
	logger := slog.New(slog.DiscardHandler)
	full := Config{Verifier: verifier, Classifier: classifier, Policy: p, Queue: &fakeQueue{}, Logger: logger}
	tests := []struct {
		name string
		edit func(*Config)
	}{
		{name: "no verifier", edit: func(c *Config) { c.Verifier = nil }},
		{name: "no classifier", edit: func(c *Config) { c.Classifier = nil }},
		{name: "no policy", edit: func(c *Config) { c.Policy = nil }},
		{name: "no queue", edit: func(c *Config) { c.Queue = nil }},
		{name: "no logger", edit: func(c *Config) { c.Logger = nil }},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			cfg := full
			tt.edit(&cfg)
			if _, err := New(cfg); !errors.Is(err, ErrInvalidConfig) {
				t.Fatalf("got %v, want ErrInvalidConfig", err)
			}
		})
	}
}

func TestTruncate_KeepsValidUTF8(t *testing.T) {
	s := strings.Repeat("a", maxLoggedLen-1) + "é"
	if got := truncate(s, maxLoggedLen); len(got) != maxLoggedLen-1 {
		t.Fatalf("got %d bytes, want %d", len(got), maxLoggedLen-1)
	}
}

func withHeader(d delivery, key, value string) delivery {
	h := make(map[string]string, len(d.headers)+1)
	for k, v := range d.headers {
		h[k] = v
	}
	h[key] = value
	d.headers = h
	return d
}

func withContentType(d delivery, contentType string) delivery {
	d.contentType = contentType
	return d
}

func withID(d delivery, id string) delivery {
	d.id = id
	return d
}
