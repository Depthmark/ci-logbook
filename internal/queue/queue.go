// Package queue holds the capture decisions intake made and no worker has
// taken yet. Queue is the contract; Memory is a bounded, in-process
// implementation that refuses work when full instead of growing
// (concurrency/5). A restart loses what Memory holds, so until a Postgres
// queue implements Queue, a delivery that was answered 202 and then lost
// must be redelivered from GitHub (R12).
package queue

import (
	"context"
	"errors"
	"fmt"
	"time"
)

// maxCapacity bounds Memory. At about 1 KB a job, a million jobs is a
// gigabyte: past that the queue is a database, not a channel.
const maxCapacity = 1_000_000

// ErrFull marks a job refused because the queue is at capacity.
var ErrFull = errors.New("capture queue is full")

// ErrInvalidCapacity marks a capacity NewMemory refuses.
var ErrInvalidCapacity = errors.New("invalid queue capacity")

// Job is one completed workflow job and the capture decision made for it.
// It carries numeric IDs for storage keys and the owner and repository names
// for the API call that fetches the log.
type Job struct {
	// DeliveryID is the X-GitHub-Delivery that brought the job.
	DeliveryID string
	// TraceID is the trace_id of the answer to that delivery, and of every
	// log line about the job.
	TraceID string
	// ReceivedAt is when the delivery came.
	ReceivedAt time.Time
	// InstallationID is the App installation that can read the job's log.
	InstallationID int64
	// OwnerID and RepoID identify the repository for storage keys.
	OwnerID int64
	RepoID  int64
	// Owner and Repo name the repository for the GitHub API, as they were
	// when the job completed.
	Owner string
	Repo  string
	// RunID, RunAttempt and JobID identify the job.
	RunID      int64
	RunAttempt int64
	JobID      int64
	// HeadSHA is the commit the job ran on, JobName and JobURL what GitHub
	// shows for the job, and Visibility the repository's: public, private or
	// internal. Each is empty when the delivery has no usable one. They are
	// for alerts: no capture depends on them.
	HeadSHA    string
	JobName    string
	JobURL     string
	Visibility string
	// RunnerClass is the class runner.Classifier gave the job's runner.
	RunnerClass string
	// Mode, Class, Rules, Rule and PolicySHA256 are the policy.Decision.
	Mode         string
	Class        string
	Rules        []string
	Rule         string
	PolicySHA256 string
}

// Queue passes jobs from intake to the capture workers.
type Queue interface {
	// Enqueue adds j without blocking, or returns ErrFull.
	Enqueue(ctx context.Context, j Job) error
	// Dequeue returns the oldest job, waiting until one arrives or ctx ends.
	Dequeue(ctx context.Context) (Job, error)
}

// Memory is a Queue held in a buffered channel. It is safe for concurrent
// use and starts no goroutine.
type Memory struct {
	jobs chan Job
}

var _ Queue = (*Memory)(nil)

// NewMemory returns an empty Memory that holds at most capacity jobs. It
// refuses a capacity under 1 or over 1,000,000 with ErrInvalidCapacity.
func NewMemory(capacity int) (*Memory, error) {
	if capacity < 1 || capacity > maxCapacity {
		return nil, fmt.Errorf("%w: must be between 1 and %d (got %d)", ErrInvalidCapacity, maxCapacity, capacity)
	}
	return &Memory{jobs: make(chan Job, capacity)}, nil
}

// Enqueue implements Queue. It returns ctx's error when ctx has already
// ended, so a request GitHub gave up on queues nothing.
func (m *Memory) Enqueue(ctx context.Context, j Job) error {
	if err := ctx.Err(); err != nil {
		return err
	}
	select {
	case m.jobs <- j:
		return nil
	default:
		return ErrFull
	}
}

// Dequeue implements Queue.
func (m *Memory) Dequeue(ctx context.Context) (Job, error) {
	select {
	case j := <-m.jobs:
		return j, nil
	case <-ctx.Done():
		return Job{}, ctx.Err()
	}
}

// Len returns the number of jobs waiting.
func (m *Memory) Len() int { return len(m.jobs) }

// Cap returns the number of jobs Memory can hold.
func (m *Memory) Cap() int { return cap(m.jobs) }
