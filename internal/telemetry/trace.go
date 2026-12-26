package telemetry

import (
	"context"
	"crypto/rand"
	"fmt"
	"net/url"
	"time"

	"github.com/depthmark/go-ghkit"
	"github.com/depthmark/go-ghkit/ratelimit"
	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/codes"
	"go.opentelemetry.io/otel/exporters/otlp/otlptrace/otlptracehttp"
	"go.opentelemetry.io/otel/sdk/resource"
	sdktrace "go.opentelemetry.io/otel/sdk/trace"
	semconv "go.opentelemetry.io/otel/semconv/v1.43.0"
	"go.opentelemetry.io/otel/trace"
	"go.opentelemetry.io/otel/trace/noop"

	"github.com/depthmark/ci-logbook/internal/queue"
)

const (
	scopeName = "github.com/depthmark/ci-logbook"
	// maxAttributeLen cuts an attribute, such as an error that quotes GitHub.
	maxAttributeLen = 256
	// exportTimeout bounds one call to the collector.
	exportTimeout = 10 * time.Second
)

// Tracer makes one trace per job. The ID of a trace is the trace_id of the
// job's log lines, and a span's attributes are keys such a line may have. A
// trace never starts from a header of the webhook, which anyone can send.
type Tracer struct {
	tracer trace.Tracer
	stop   func(context.Context) error
}

// NoTracer returns a Tracer that records nothing.
func NoTracer() *Tracer {
	return &Tracer{tracer: noop.NewTracerProvider().Tracer(scopeName), stop: func(context.Context) error { return nil }}
}

// NewTracer returns a Tracer that gives processor the spans of a share of the
// jobs, from 0 to 1.
func NewTracer(processor sdktrace.SpanProcessor, share float64) (*Tracer, error) {
	// The environment, read last, may rename the service.
	res, err := resource.New(context.Background(), resource.WithTelemetrySDK(), resource.WithAttributes(semconv.ServiceName("ci-logbook")), resource.WithFromEnv())
	if err != nil {
		return nil, fmt.Errorf("naming the service: %w", err)
	}
	limits := sdktrace.NewSpanLimits()
	limits.AttributeValueLengthLimit = maxAttributeLen
	provider := sdktrace.NewTracerProvider(
		sdktrace.WithSpanProcessor(processor),
		sdktrace.WithSampler(sdktrace.ParentBased(sdktrace.TraceIDRatioBased(share))),
		sdktrace.WithIDGenerator(ids{}),
		sdktrace.WithRawSpanLimits(limits),
		sdktrace.WithResource(res),
	)
	return &Tracer{tracer: provider.Tracer(scopeName), stop: provider.Shutdown}, nil
}

// Export returns a Tracer that sends its spans to the collector at endpoint,
// an OTLP over HTTP address, in the background: no job waits for it, and spans
// are dropped when it does not keep up.
func Export(ctx context.Context, endpoint string, share float64) (*Tracer, error) {
	u, err := url.Parse(endpoint)
	if err != nil {
		return nil, fmt.Errorf("the collector's address: %w", err)
	}
	if u.Path == "" || u.Path == "/" {
		u.Path = "/v1/traces"
	}
	exporter, err := otlptracehttp.New(ctx, otlptracehttp.WithEndpointURL(u.String()), otlptracehttp.WithTimeout(exportTimeout))
	if err != nil {
		return nil, fmt.Errorf("building the exporter: %w", err)
	}
	return NewTracer(sdktrace.NewBatchSpanProcessor(exporter), share)
}

// Shutdown sends the spans that are left, until ctx ends.
func (t *Tracer) Shutdown(ctx context.Context) error { return t.stop(ctx) }

// Span is a step of a job.
type Span struct{ span trace.Span }

// StartJob starts the trace of j at the time its delivery came. Every other
// span of the job starts from the context it returns.
func (t *Tracer) StartJob(ctx context.Context, j queue.Job) (context.Context, Span) {
	if id, err := trace.TraceIDFromHex(j.TraceID); err == nil {
		ctx = context.WithValue(ctx, traceIDKey{}, id)
	}
	ctx, span := t.tracer.Start(ctx, "job", trace.WithNewRoot(), trace.WithTimestamp(j.ReceivedAt), trace.WithAttributes(attributes(Job(j))...))
	return ctx, Span{span}
}

// Start starts the span of a step now.
func (t *Tracer) Start(ctx context.Context, name string) (context.Context, Span) {
	ctx, span := t.tracer.Start(ctx, name)
	return ctx, Span{span}
}

// Record adds the span of a step that is over. A non-nil err marks it failed,
// and args are keys and values as on a log line.
func (t *Tracer) Record(ctx context.Context, name string, start, end time.Time, err error, args ...any) context.Context {
	ctx, span := t.tracer.Start(ctx, name, trace.WithTimestamp(start))
	Span{span}.endAt(end, err, args)
	return ctx
}

// Do runs step as a span.
func (t *Tracer) Do(ctx context.Context, name string, step func(context.Context) error) error {
	ctx, span := t.Start(ctx, name)
	err := step(ctx)
	span.End(err)
	return err
}

// End ends the span now. A non-nil err marks it failed.
func (s Span) End(err error, args ...any) { s.endAt(time.Now(), err, args) }

func (s Span) endAt(end time.Time, err error, args []any) {
	s.span.SetAttributes(attributes(args)...)
	if err != nil {
		s.span.SetStatus(codes.Error, "")
		s.span.SetAttributes(attribute.String("error", err.Error()))
	} else {
		s.span.SetStatus(codes.Ok, "")
	}
	s.span.End(trace.WithTimestamp(end))
}

// attributes turns the keys and values of a log line into attributes.
func attributes(args []any) []attribute.KeyValue {
	out := make([]attribute.KeyValue, 0, len(args)/2)
	for i := 0; i+1 < len(args); i += 2 {
		key := attribute.Key(fmt.Sprint(args[i]))
		switch v := args[i+1].(type) {
		case int:
			out = append(out, key.Int(v))
		case int64:
			out = append(out, key.Int64(v))
		default:
			out = append(out, key.String(fmt.Sprint(v)))
		}
	}
	return out
}

// TraceTokens adds to hooks a span for each installation token a step waited
// for. One that was cached has none.
func (t *Tracer) TraceTokens(hooks *ghkit.Trace) {
	type startKey struct{}
	hooks.TokenStart = func(ctx context.Context, _ ghkit.TokenScope) context.Context {
		return context.WithValue(ctx, startKey{}, time.Now())
	}
	hooks.TokenDone = func(ctx context.Context, _ ghkit.TokenScope, result ghkit.CacheResult, err error) {
		if start, ok := ctx.Value(startKey{}).(time.Time); ok && result != ghkit.CacheHit {
			t.Record(ctx, "github token", start, time.Now(), err)
		}
	}
}

// TraceWaits adds to hooks a span for each call held back by GitHub's limits. A
// call that would wait past its deadline is refused instead, and has none.
func (t *Tracer) TraceWaits(hooks *ratelimit.Trace) {
	hooks.WaitDone = func(ctx context.Context, _ ratelimit.Outcome, waited time.Duration) {
		if waited >= time.Millisecond {
			now := time.Now()
			t.Record(ctx, "github wait", now.Add(-waited), now, nil)
		}
	}
}

type traceIDKey struct{}

// ids gives a job's trace the ID its context holds.
type ids struct{}

func (g ids) NewIDs(ctx context.Context) (trace.TraceID, trace.SpanID) {
	id, ok := ctx.Value(traceIDKey{}).(trace.TraceID)
	if !ok {
		_, _ = rand.Read(id[:])
	}
	return id, g.NewSpanID(ctx, id)
}

func (ids) NewSpanID(context.Context, trace.TraceID) trace.SpanID {
	var id trace.SpanID
	// crypto/rand.Read never returns an error since Go 1.24.
	_, _ = rand.Read(id[:])
	return id
}
