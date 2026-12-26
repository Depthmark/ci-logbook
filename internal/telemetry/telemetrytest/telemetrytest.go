// Package telemetrytest checks the log lines and the spans about a job.
package telemetrytest

import (
	"encoding/json"
	"strings"
	"testing"

	"go.opentelemetry.io/otel/codes"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	"go.opentelemetry.io/otel/sdk/trace/tracetest"

	"github.com/depthmark/ci-logbook/internal/telemetry"
)

// NewTracer returns a Tracer that keeps every span in memory.
func NewTracer(t testing.TB) (*telemetry.Tracer, *tracetest.InMemoryExporter) {
	t.Helper()
	spans := tracetest.NewInMemoryExporter()
	tracer, err := telemetry.NewTracer(Processor(spans), 1)
	if err != nil {
		t.Fatalf("NewTracer: %v", err)
	}
	return tracer, spans
}

// Processor passes each span to spans as it ends.
func Processor(spans *tracetest.InMemoryExporter) sdktrace.SpanProcessor {
	return sdktrace.NewSimpleSpanProcessor(spans)
}

// CheckSpans fails t when a span has no outcome, a key outside the list of
// package telemetry, or an attribute that holds one of secrets.
func CheckSpans(t testing.TB, spans tracetest.SpanStubs, secrets ...string) {
	t.Helper()
	for _, span := range spans {
		if span.Status.Code == codes.Unset {
			t.Errorf("the span %q does not say whether it went well", span.Name)
		}
		for _, a := range span.Attributes {
			if !telemetry.Allowed(string(a.Key)) {
				t.Errorf("the span %q has the key %q, which package telemetry does not list", span.Name, a.Key)
			}
			for _, secret := range secrets {
				if strings.Contains(a.Value.String(), secret) {
					t.Errorf("the span %q holds %q in %s", span.Name, secret, a.Key)
				}
			}
		}
	}
}

// CheckLines fails t when a JSON line in logs that names a job has no trace_id
// or a key outside the list of package telemetry.
func CheckLines(t testing.TB, logs string) {
	t.Helper()
	for text := range strings.Lines(logs) {
		var line map[string]any
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Errorf("log line %q: %v", text, err)
			continue
		}
		if _, ok := line["job_id"]; !ok {
			continue
		}
		if id, _ := line["trace_id"].(string); id == "" {
			t.Errorf("a line about a job has no trace_id: %s", text)
		}
		for key := range line {
			if key != "time" && key != "level" && key != "msg" && !telemetry.Allowed(key) {
				t.Errorf("a line about a job has the key %q, which package telemetry does not list: %s", key, text)
			}
		}
	}
}
