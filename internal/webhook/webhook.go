// Package webhook is logbook's POST /webhook endpoint for GitHub App
// deliveries. go-ghkit's webhook package checks each X-Hub-Signature-256
// against the current and the next secret before anything reads the body
// (github/4). This package then parses a verified workflow_job delivery with
// go-github (github/1), classifies the job's runner, asks the capture policy,
// and queues the decision, well inside GitHub's 10 seconds.
//
// Only a completed workflow_job is queued. Every other verified event and
// action is answered 202 and dropped, and a signed payload that is not a
// usable workflow_job, such as another event's payload replayed under this
// event name, is refused. Every response carries JSON with a trace_id; a
// refusal also carries a stable code, and its reason goes to the log only
// (http/5).
package webhook

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"

	ghwebhook "github.com/depthmark/go-ghkit/webhook"
	"github.com/google/go-github/v93/github"

	"github.com/depthmark/ci-logbook/internal/policy"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/runner"
)

const (
	eventWorkflowJob = "workflow_job"
	actionCompleted  = "completed"
)

// Response codes. Clients and dashboards branch on them, so they never
// change meaning.
const (
	CodeMalformedDelivery = "malformed_delivery"
	CodeInvalidSignature  = "invalid_signature"
	CodeMethodNotAllowed  = "method_not_allowed"
	CodeBodyTooLarge      = "body_too_large"
	CodeUnsupportedType   = "unsupported_media_type"
	CodeMalformedPayload  = "malformed_payload"
	CodeQueueFull         = "queue_full"
	CodeQueueUnavailable  = "queue_unavailable"
)

// Statuses of a delivery answered 202.
const (
	StatusQueued  = "queued"
	StatusIgnored = "ignored"
)

var (
	// ownerPattern and repoPattern bound the names a payload carries before
	// they reach a GitHub API path in task 0003. go-github does not escape
	// path segments, so a "/" or ".." must never get that far (security/2).
	ownerPattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]{0,99}$`)
	repoPattern  = regexp.MustCompile(`^[A-Za-z0-9._-]{1,100}$`)

	// shaPattern, jobURLPattern and visibilityPattern bound the fields an
	// alert writes to GitHub. The URL has no character Markdown reads.
	shaPattern        = regexp.MustCompile(`^([0-9a-f]{40}|[0-9a-f]{64})$`)
	jobURLPattern     = regexp.MustCompile(`^https://[A-Za-z0-9.-]{1,253}(:[0-9]{1,5})?/[A-Za-z0-9._/-]{1,512}$`)
	visibilityPattern = regexp.MustCompile(`^(public|private|internal)$`)
)

// Enqueuer is the part of queue.Queue the endpoint uses.
type Enqueuer interface {
	Enqueue(ctx context.Context, j queue.Job) error
}

// Config is what New needs. Every field is required.
type Config struct {
	Verifier   *ghwebhook.Verifier
	Classifier *runner.Classifier
	Policy     *policy.Policy
	Queue      Enqueuer
	Logger     *slog.Logger
}

// ErrInvalidConfig marks a Config New refuses.
var ErrInvalidConfig = errors.New("invalid webhook endpoint configuration")

type endpoint struct {
	classifier *runner.Classifier
	policy     *policy.Policy
	queue      Enqueuer
	logger     *slog.Logger
}

// New returns the http.Handler of POST /webhook. Mount it without a method
// pattern: it answers any other method with 405 and Allow: POST itself.
func New(cfg Config) (http.Handler, error) {
	switch {
	case cfg.Verifier == nil:
		return nil, fmt.Errorf("%w: the verifier is nil", ErrInvalidConfig)
	case cfg.Classifier == nil:
		return nil, fmt.Errorf("%w: the runner classifier is nil", ErrInvalidConfig)
	case cfg.Policy == nil:
		return nil, fmt.Errorf("%w: the capture policy is nil", ErrInvalidConfig)
	case cfg.Queue == nil:
		return nil, fmt.Errorf("%w: the queue is nil", ErrInvalidConfig)
	case cfg.Logger == nil:
		return nil, fmt.Errorf("%w: the logger is nil", ErrInvalidConfig)
	}
	e := &endpoint{classifier: cfg.Classifier, policy: cfg.Policy, queue: cfg.Queue, logger: cfg.Logger}
	h, err := ghwebhook.NewHandler(cfg.Verifier, e.deliver, e.refuse)
	if err != nil {
		return nil, fmt.Errorf("building the webhook handler: %w", err)
	}
	return h, nil
}

// deliver handles a delivery go-ghkit verified, ping excepted.
func (e *endpoint) deliver(w http.ResponseWriter, r *http.Request, d ghwebhook.Delivery) {
	ctx, received := r.Context(), time.Now()
	traceID := newTraceID()
	log := e.logger.With("trace_id", traceID, "delivery_id", d.ID, "event", d.Event, "secret", d.Secret.String())

	if d.Event != eventWorkflowJob {
		log.DebugContext(ctx, "webhook event ignored")
		writeStatus(w, StatusIgnored, traceID)
		return
	}
	parsed, err := github.ParseWebHook(d.Event, d.Payload)
	ev, ok := parsed.(*github.WorkflowJobEvent)
	if err != nil || !ok {
		log.WarnContext(ctx, "webhook payload refused", "code", CodeMalformedPayload, "error", fmt.Errorf("parsing the workflow_job payload: %w", err))
		writeError(w, http.StatusBadRequest, CodeMalformedPayload, traceID)
		return
	}
	if ev.GetAction() != actionCompleted {
		log.DebugContext(ctx, "webhook action ignored", "action", truncate(ev.GetAction(), maxLoggedLen))
		writeStatus(w, StatusIgnored, traceID)
		return
	}
	job, rj, err := jobFrom(ev)
	if err != nil {
		log.WarnContext(ctx, "webhook payload refused", "code", CodeMalformedPayload, "error", err)
		writeError(w, http.StatusBadRequest, CodeMalformedPayload, traceID)
		return
	}

	job.DeliveryID, job.TraceID, job.ReceivedAt = d.ID, traceID, received
	job.RunnerClass = e.classifier.Classify(rj)
	decision := e.policy.Decide(policy.Input{RunnerClass: job.RunnerClass, Labels: rj.Labels})
	job.Mode, job.Class, job.Rules, job.Rule, job.PolicySHA256 = string(decision.Mode), decision.Class, decision.Rules, decision.Rule, decision.PolicySHA256

	log = log.With(
		"installation_id", job.InstallationID,
		"owner_id", job.OwnerID,
		"repo_id", job.RepoID,
		"run_id", job.RunID,
		"run_attempt", job.RunAttempt,
		"job_id", job.JobID,
		"runner_class", job.RunnerClass,
		"rules", job.Rules,
		"rule", job.Rule,
		"mode", job.Mode,
		"class", job.Class,
		"policy_sha256", job.PolicySHA256,
	)
	if err := e.queue.Enqueue(ctx, job); err != nil {
		code := CodeQueueUnavailable
		if errors.Is(err, queue.ErrFull) {
			code = CodeQueueFull
		}
		// 503 marks the delivery failed in GitHub, where it can be
		// redelivered; a 202 here would lose the job (R12).
		log.ErrorContext(ctx, "capture not queued", "code", code, "error", err)
		writeError(w, http.StatusServiceUnavailable, code, traceID)
		return
	}
	log.InfoContext(ctx, "capture decided")
	writeStatus(w, StatusQueued, traceID)
}

// refuse writes go-ghkit's refusal of a delivery, before its payload is read.
func (e *endpoint) refuse(w http.ResponseWriter, r *http.Request, status int, err error) {
	traceID := newTraceID()
	code := codeOf(status)
	e.logger.WarnContext(r.Context(), "webhook refused", "trace_id", traceID, "status", status, "code", code, "error", err)
	writeError(w, status, code, traceID)
}

// codeOf maps a status from go-ghkit's Handler to its stable code.
func codeOf(status int) string {
	switch status {
	case http.StatusUnauthorized:
		return CodeInvalidSignature
	case http.StatusMethodNotAllowed:
		return CodeMethodNotAllowed
	case http.StatusRequestEntityTooLarge:
		return CodeBodyTooLarge
	case http.StatusUnsupportedMediaType:
		return CodeUnsupportedType
	default:
		return CodeMalformedDelivery
	}
}

// jobFrom checks the fields of a completed workflow_job that later steps act
// on, since GitHub signs the payload and not the event name it came under.
func jobFrom(ev *github.WorkflowJobEvent) (queue.Job, runner.Job, error) {
	wj, repo := ev.GetWorkflowJob(), ev.GetRepo()
	switch {
	case ev.WorkflowJob == nil:
		return queue.Job{}, runner.Job{}, errors.New("workflow_job is missing")
	case wj.GetID() <= 0, wj.GetRunID() <= 0, wj.GetRunAttempt() < 1:
		return queue.Job{}, runner.Job{}, errors.New("workflow_job.id, run_id or run_attempt is missing")
	case ev.GetInstallation().GetID() <= 0:
		return queue.Job{}, runner.Job{}, errors.New("installation.id is missing: logbook reads deliveries of its own App only")
	case repo.GetID() <= 0, repo.GetOwner().GetID() <= 0:
		return queue.Job{}, runner.Job{}, errors.New("repository.id or repository.owner.id is missing")
	case !ownerPattern.MatchString(repo.GetOwner().GetLogin()):
		return queue.Job{}, runner.Job{}, fmt.Errorf("repository.owner.login must match %s", ownerPattern)
	case !repoPattern.MatchString(repo.GetName()) || repo.GetName() == "." || repo.GetName() == "..":
		return queue.Job{}, runner.Job{}, fmt.Errorf("repository.name must match %s", repoPattern)
	}
	job := queue.Job{
		InstallationID: ev.GetInstallation().GetID(),
		OwnerID:        repo.GetOwner().GetID(),
		RepoID:         repo.GetID(),
		Owner:          repo.GetOwner().GetLogin(),
		Repo:           repo.GetName(),
		RunID:          wj.GetRunID(),
		RunAttempt:     wj.GetRunAttempt(),
		JobID:          wj.GetID(),
		HeadSHA:        shaPattern.FindString(wj.GetHeadSHA()),
		JobName:        truncate(wj.GetName(), maxJobNameLen),
		JobURL:         jobURLPattern.FindString(wj.GetHTMLURL()),
		Visibility:     visibilityPattern.FindString(repo.GetVisibility()),
	}
	return job, runner.FromWorkflowJob(wj), nil
}

type statusBody struct {
	Status  string `json:"status"`
	TraceID string `json:"trace_id"`
}

type errorBody struct {
	Code    string `json:"code"`
	Message string `json:"message"`
	TraceID string `json:"trace_id"`
}

func writeStatus(w http.ResponseWriter, status, traceID string) {
	writeJSON(w, http.StatusAccepted, statusBody{Status: status, TraceID: traceID})
}

// writeError answers status with a generic message: the reason is in the log
// under the same trace_id.
func writeError(w http.ResponseWriter, status int, code, traceID string) {
	writeJSON(w, status, errorBody{Code: code, Message: http.StatusText(status), TraceID: traceID})
}

func writeJSON(w http.ResponseWriter, status int, body any) {
	h := w.Header()
	h.Set("Content-Type", "application/json")
	h.Set("X-Content-Type-Options", "nosniff")
	h.Set("Cache-Control", "no-store")
	w.WriteHeader(status)
	// The status is sent: a client that hung up changes nothing.
	_ = json.NewEncoder(w).Encode(body)
}

// newTraceID returns 16 random bytes in hex, the form of a W3C trace ID.
func newTraceID() string {
	var b [16]byte
	// crypto/rand.Read never returns an error since Go 1.24.
	_, _ = rand.Read(b[:])
	return hex.EncodeToString(b[:])
}

// maxLoggedLen caps a payload string before it reaches a log line
// (observability/5).
const maxLoggedLen = 64

// maxJobNameLen caps a job's name, which its workflow chooses freely.
const maxJobNameLen = 100

// truncate cuts s to limit bytes, dropping a character the cut splits.
func truncate(s string, limit int) string {
	if len(s) <= limit {
		return s
	}
	return strings.ToValidUTF8(s[:limit], "")
}
