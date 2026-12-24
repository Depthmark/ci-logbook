package queue

import (
	"context"
	"errors"
	"sync"
	"testing"
	"testing/synctest"
	"time"
)

func TestMemory_FIFOThenFull(t *testing.T) {
	q, err := NewMemory(2)
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx := t.Context()
	for _, id := range []int64{1, 2} {
		if err := q.Enqueue(ctx, Job{JobID: id}); err != nil {
			t.Fatalf("Enqueue(%d): %v", id, err)
		}
	}
	if err := q.Enqueue(ctx, Job{JobID: 3}); !errors.Is(err, ErrFull) {
		t.Fatalf("got %v, want ErrFull", err)
	}
	if got := q.Len(); got != 2 {
		t.Fatalf("got Len %d, want 2", got)
	}
	for _, want := range []int64{1, 2} {
		j, err := q.Dequeue(ctx)
		if err != nil {
			t.Fatalf("Dequeue: %v", err)
		}
		if j.JobID != want {
			t.Fatalf("got job %d, want %d", j.JobID, want)
		}
	}
}

func TestMemory_EnqueueAfterContextEnds(t *testing.T) {
	q, err := NewMemory(1)
	if err != nil {
		t.Fatalf("NewMemory: %v", err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	cancel()
	if err := q.Enqueue(ctx, Job{JobID: 1}); !errors.Is(err, context.Canceled) {
		t.Fatalf("got %v, want context.Canceled", err)
	}
	if q.Len() != 0 {
		t.Fatal("a job was queued on an ended context")
	}
}

func TestMemory_DequeueWaitsUntilContextEnds(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, err := NewMemory(1)
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		defer cancel()
		if _, err := q.Dequeue(ctx); !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("got %v, want context.DeadlineExceeded", err)
		}
	})
}

func TestMemory_DequeueWakesOnEnqueue(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		q, err := NewMemory(1)
		if err != nil {
			t.Fatalf("NewMemory: %v", err)
		}
		var wg sync.WaitGroup
		var got Job
		wg.Go(func() {
			got, _ = q.Dequeue(t.Context())
		})
		synctest.Wait()
		if err := q.Enqueue(t.Context(), Job{JobID: 7}); err != nil {
			t.Fatalf("Enqueue: %v", err)
		}
		wg.Wait()
		if got.JobID != 7 {
			t.Fatalf("got job %d, want 7", got.JobID)
		}
	})
}

func TestNewMemory_Rejected(t *testing.T) {
	for _, capacity := range []int{0, -1, maxCapacity + 1} {
		if _, err := NewMemory(capacity); !errors.Is(err, ErrInvalidCapacity) {
			t.Fatalf("NewMemory(%d): got %v, want ErrInvalidCapacity", capacity, err)
		}
	}
}
