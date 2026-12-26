// Package telemetry says how a job is named in everything logbook tells of it
// (observability/4), and traces it. One list holds every key a log line or a
// span about a job may have, so a new one, which could carry a secret or a
// repository's text, is a reviewed change.
package telemetry

import (
	"slices"

	"github.com/depthmark/ci-logbook/internal/queue"
)

// keys are the keys a line or a span about a job may have, beside slog's own.
var keys = []string{
	// The job.
	"trace_id", "delivery_id", "installation_id", "owner_id", "owner", "repo_id", "repo",
	"run_id", "run_attempt", "job_id", "job_name", "job_url", "visibility",
	// The capture decision.
	"event", "secret", "runner_class", "rules", "rule", "mode", "class", "policy_sha256",
	// The log.
	"key", "content_sha256", "content_bytes", "stored_sha256", "stored_bytes",
	// The scans.
	"scanner", "version", "image", "status", "scan_status", "findings", "count",
	// How it went.
	"result", "code", "error", "attempts", "retry_in", "queued_ms", "captured_ms", "scan_wait_ms", "scanned_ms",
}

// Allowed reports whether a line or a span about a job may have key.
func Allowed(key string) bool { return slices.Contains(keys, key) }

// Job returns the keys and values that name j on a log line or a span.
func Job(j queue.Job) []any {
	return []any{
		"trace_id", j.TraceID,
		"delivery_id", j.DeliveryID,
		"repo_id", j.RepoID,
		"run_id", j.RunID,
		"run_attempt", j.RunAttempt,
		"job_id", j.JobID,
	}
}
