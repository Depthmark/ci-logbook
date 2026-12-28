package telemetry_test

import (
	"bytes"
	"context"
	"encoding/hex"
	"errors"
	"io"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	ghkit "github.com/depthmark/go-ghkit"
	"github.com/depthmark/go-ghkit/ratelimit"
	"go.opentelemetry.io/otel/codes"

	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/telemetry"
	"github.com/depthmark/ci-logbook/internal/telemetry/telemetrytest"
)

const traceID = "4bf92f3577b34da6a3ce929d0e0e4736"

func TestExport_SendsToTheCollector(t *testing.T) {
	var mu sync.Mutex
	var paths []string
	var bodies bytes.Buffer
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		mu.Lock()
		defer mu.Unlock()
		paths = append(paths, r.URL.Path)
		_, _ = io.Copy(&bodies, r.Body)
	}))
	defer collector.Close()
	for _, endpoint := range []string{collector.URL, collector.URL + "/", collector.URL + "/otlp/v1/traces"} {
		tracer, err := telemetry.Export(t.Context(), endpoint, 1)
		if err != nil {
			t.Fatalf("Export: %v", err)
		}
		_, span := tracer.StartJob(t.Context(), queue.Job{TraceID: traceID, JobID: 44, ReceivedAt: time.Now()})
		span.End(nil, "result", "stored")
		if err := tracer.Shutdown(t.Context()); err != nil {
			t.Fatalf("Shutdown: %v", err)
		}
	}
	if want := []string{"/v1/traces", "/v1/traces", "/otlp/v1/traces"}; !slices.Equal(paths, want) {
		t.Errorf("got calls to %q, want %q", paths, want)
	}
	id, _ := hex.DecodeString(traceID)
	for _, want := range [][]byte{id, []byte("ci-logbook"), []byte("job"), []byte("stored")} {
		if !bytes.Contains(bodies.Bytes(), want) {
			t.Errorf("the collector did not get %q", want)
		}
	}
}

func TestExport_ASilentCollectorHoldsNobodyUp(t *testing.T) {
	release := make(chan struct{})
	collector := httptest.NewServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { <-release }))
	defer collector.Close()
	defer close(release)
	tracer, err := telemetry.Export(t.Context(), collector.URL, 1)
	if err != nil {
		t.Fatalf("Export: %v", err)
	}
	began := time.Now()
	for range 10_000 { // more than the exporter keeps
		_, span := tracer.StartJob(t.Context(), queue.Job{TraceID: traceID})
		span.End(nil)
	}
	if took := time.Since(began); took > 2*time.Second {
		t.Errorf("10000 jobs took %s with a collector that does not answer", took)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	began = time.Now()
	if err := tracer.Shutdown(ctx); err == nil || time.Since(began) > 2*time.Second {
		t.Errorf("the stop took %s and said %v, want its time limit", time.Since(began), err)
	}
}

func TestTracer_KeepsAShareOfTheJobs(t *testing.T) {
	var got []bool
	for _, share := range []float64{1, 0.000001} {
		_, spans := telemetrytest.NewTracer(t)
		tracer, err := telemetry.NewTracer(telemetrytest.Processor(spans), share)
		if err != nil {
			t.Fatal(err)
		}
		ctx, span := tracer.StartJob(t.Context(), queue.Job{TraceID: traceID})
		_ = tracer.Do(ctx, "step", func(context.Context) error { return nil })
		span.End(nil)
		got = append(got, len(spans.GetSpans()) == 2)
	}
	if !slices.Equal(got, []bool{true, false}) {
		t.Errorf("got jobs traced %v, want the first only", got)
	}
}

func TestTracer_Hooks(t *testing.T) {
	tracer, spans := telemetrytest.NewTracer(t)
	tokens, waits := &ghkit.Trace{}, &ratelimit.Trace{}
	tracer.TraceTokens(tokens)
	tracer.TraceWaits(waits)
	ctx, span := tracer.StartJob(t.Context(), queue.Job{TraceID: traceID})
	for _, result := range []ghkit.CacheResult{ghkit.CacheHit, ghkit.CacheMiss, ghkit.CacheShared} {
		tokens.TokenDone(tokens.TokenStart(ctx, ghkit.TokenScope{}), ghkit.TokenScope{}, result, errors.New(strings.Repeat("x", 1000)))
	}
	waits.WaitDone(ctx, "", 0)
	waits.WaitDone(ctx, "", 3*time.Second)
	span.End(nil)

	stubs := spans.GetSpans()
	telemetrytest.CheckSpans(t, stubs)
	var names []string
	for _, s := range stubs {
		names = append(names, s.Name)
		if s.SpanContext.TraceID().String() != traceID {
			t.Errorf("the span %q is outside the job's trace", s.Name)
		}
		if s.Name == "github token" && (s.Status.Code != codes.Error || len(s.Attributes[0].Value.AsString()) != 256) {
			t.Errorf("got %v %v, want a failure whose text is cut", s.Status, s.Attributes)
		}
		if s.Name == "github wait" && s.EndTime.Sub(s.StartTime) != 3*time.Second {
			t.Errorf("the wait lasts %s, want 3s", s.EndTime.Sub(s.StartTime))
		}
	}
	if want := []string{"github token", "github token", "github wait", "job"}; !slices.Equal(names, want) {
		t.Errorf("got spans %q, want %q: nothing waited for a cached token or a free call", names, want)
	}
}
