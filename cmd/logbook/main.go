// Command logbook receives the workflow_job deliveries of the logbook GitHub
// App, verifies each signature, and decides from the capture policy which job
// logs to keep. It exits non-zero, naming the setting, on any configuration
// or policy error.
package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"os/signal"
	"strconv"
	"syscall"
	"time"

	ghwebhook "github.com/depthmark/go-ghkit/webhook"

	"github.com/depthmark/ci-logbook/internal/config"
	"github.com/depthmark/ci-logbook/internal/policy"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/runner"
	"github.com/depthmark/ci-logbook/internal/webhook"
)

// Server timeouts (http/1). GitHub gives a delivery 10 seconds end to end,
// so nothing on /webhook needs longer.
const (
	readHeaderTimeout = 5 * time.Second
	readTimeout       = 10 * time.Second
	writeTimeout      = 10 * time.Second
	idleTimeout       = 120 * time.Second
)

func main() {
	os.Exit(run(context.Background(), os.Args[1:], os.Stdout, os.Stderr))
}

// run starts logbook and returns its exit code: 0 after a clean stop, 1 on a
// configuration or runtime error, 2 on a bad flag.
func run(ctx context.Context, args []string, stdout, stderr io.Writer) int {
	ctx, stop := signal.NotifyContext(ctx, os.Interrupt, syscall.SIGTERM)
	defer stop()

	flags := flag.NewFlagSet("logbook", flag.ContinueOnError)
	flags.SetOutput(stderr)
	configPath := flags.String("config", "", "path of the YAML configuration file; LOGBOOK_* variables override it")
	if err := flags.Parse(args); err != nil {
		return 2
	}

	boot := slog.New(slog.NewJSONHandler(stdout, nil))
	cfg, err := config.Load(*configPath)
	if err != nil {
		boot.Error("configuration refused", "error", err)
		return 1
	}
	logger := slog.New(slog.NewJSONHandler(stdout, &slog.HandlerOptions{Level: logLevel(cfg.Server.LogLevel)}))

	svc, err := build(cfg, logger)
	if err != nil {
		logger.Error("startup refused", "error", err)
		return 1
	}
	addr := net.JoinHostPort(cfg.Server.Host, strconv.Itoa(cfg.Server.Port))
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		logger.Error("listen failed", "addr", addr, "error", err)
		return 1
	}
	if err := svc.serve(ctx, ln, cfg.Server.ShutdownTimeout); err != nil {
		logger.Error("server stopped with an error", "error", err)
		return 1
	}
	return 0
}

// service is logbook, built and not yet serving.
type service struct {
	handler http.Handler
	queue   *queue.Memory
	logger  *slog.Logger
}

// build connects every component from cfg. It is the composition root.
func build(cfg *config.Settings, logger *slog.Logger) (*service, error) {
	secrets, err := cfg.Webhook.Secrets()
	if err != nil {
		return nil, err
	}
	verifier, err := ghwebhook.NewVerifier(cfg.Webhook.MaxBodyBytes, secrets...)
	if err != nil {
		return nil, fmt.Errorf("building the webhook verifier: %w", err)
	}
	classifier, err := runner.NewClassifier(cfg.Runner.Mappings())
	if err != nil {
		return nil, fmt.Errorf("runner.classes%w", err)
	}
	capturePolicy, err := policy.Load(cfg.Policy.File, classifier.Classes())
	if err != nil {
		return nil, fmt.Errorf("loading policy.file: %w", err)
	}
	q, err := queue.NewMemory(cfg.Queue.Capacity)
	if err != nil {
		return nil, fmt.Errorf("queue.capacity: %w", err)
	}
	endpoint, err := webhook.New(webhook.Config{
		Verifier:   verifier,
		Classifier: classifier,
		Policy:     capturePolicy,
		Queue:      q,
		Logger:     logger,
	})
	if err != nil {
		return nil, err
	}

	mux := http.NewServeMux()
	// No method in the pattern: the endpoint answers 405 in its own JSON.
	mux.Handle("/webhook", endpoint)
	mux.HandleFunc("GET /health", statusOK)
	mux.HandleFunc("GET /ready", statusOK)

	logger.Info("logbook configured",
		"policy_file", cfg.Policy.File,
		"policy_sha256", capturePolicy.SHA256(),
		"policy_rules", capturePolicy.Len(),
		"runner_classes", classifier.Classes(),
		"webhook_secrets", len(secrets),
		"max_body_bytes", cfg.Webhook.MaxBodyBytes,
		"queue_capacity", q.Cap(),
	)
	return &service{handler: mux, queue: q, logger: logger}, nil
}

// serve answers on ln until ctx ends, then stops taking requests and waits
// up to shutdownTimeout for those in flight.
func (s *service) serve(ctx context.Context, ln net.Listener, shutdownTimeout time.Duration) error {
	srv := &http.Server{
		Handler:           s.handler,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn),
	}
	served := make(chan error, 1)
	go func() { served <- srv.Serve(ln) }()
	s.logger.Info("logbook listening", "addr", ln.Addr().String())

	select {
	case err := <-served:
		return fmt.Errorf("serving: %w", err)
	case <-ctx.Done():
	}
	// The request context is gone: a stop must still drain what is in flight.
	shutdownCtx, cancel := context.WithTimeout(context.Background(), shutdownTimeout)
	defer cancel()
	if err := srv.Shutdown(shutdownCtx); err != nil {
		return fmt.Errorf("shutting down: %w", err)
	}
	if err := <-served; !errors.Is(err, http.ErrServerClosed) {
		return fmt.Errorf("serving: %w", err)
	}
	if n := s.queue.Len(); n > 0 {
		// The in-memory queue has no consumer until task 0003, and no
		// storage until a Postgres queue: these must be redelivered.
		s.logger.Warn("queued jobs dropped at stop", "jobs", n)
	}
	s.logger.Info("logbook stopped")
	return nil
}

func statusOK(w http.ResponseWriter, _ *http.Request) {
	w.Header().Set("Content-Type", "application/json")
	w.Header().Set("Cache-Control", "no-store")
	_, _ = io.WriteString(w, `{"status":"ok"}`+"\n")
}

func logLevel(level string) slog.Level {
	switch level {
	case "debug":
		return slog.LevelDebug
	case "warn":
		return slog.LevelWarn
	case "error":
		return slog.LevelError
	default:
		return slog.LevelInfo
	}
}
