// Command logbook receives the workflow_job deliveries of the logbook GitHub
// App, verifies each signature, decides from the capture policy which job logs
// to keep, stores those once, has the configured secret scanners read them, and
// alerts on what they find. It exits non-zero, naming the setting, on any
// configuration or policy error.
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

	ghkit "github.com/depthmark/go-ghkit"
	"github.com/depthmark/go-ghkit/azure"
	ghwebhook "github.com/depthmark/go-ghkit/webhook"
	"go.opentelemetry.io/otel"

	"github.com/depthmark/ci-logbook/internal/alert"
	"github.com/depthmark/ci-logbook/internal/capture"
	"github.com/depthmark/ci-logbook/internal/config"
	"github.com/depthmark/ci-logbook/internal/metrics"
	"github.com/depthmark/ci-logbook/internal/policy"
	"github.com/depthmark/ci-logbook/internal/queue"
	"github.com/depthmark/ci-logbook/internal/runner"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/sink/fs"
	"github.com/depthmark/ci-logbook/internal/telemetry"
	"github.com/depthmark/ci-logbook/internal/token"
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

const (
	// githubTimeout bounds each call to GitHub or github-sts.
	githubTimeout = 30 * time.Second
	// primeTimeout bounds the App's first signature at startup, a call to
	// Azure when the key is in Key Vault.
	primeTimeout = 30 * time.Second
	// revokeTimeout bounds the end of the GitHub tokens at a stop.
	revokeTimeout = 5 * time.Second
	// flushTimeout bounds the last call to the trace collector at a stop.
	flushTimeout = 3 * time.Second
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

	svc, err := build(ctx, cfg, logger)
	if err != nil {
		logger.Error("startup refused", "error", err)
		return 1
	}
	var listeners [2]net.Listener
	for i, port := range []int{cfg.Server.Port, cfg.Metrics.Port} {
		addr := net.JoinHostPort(cfg.Server.Host, strconv.Itoa(port))
		if listeners[i], err = net.Listen("tcp", addr); err != nil {
			logger.Error("listen failed", "addr", addr, "error", err)
			return 1
		}
	}
	if err := svc.serve(ctx, listeners[0], listeners[1], cfg.Server.ShutdownTimeout); err != nil {
		logger.Error("server stopped with an error", "error", err)
		return 1
	}
	return 0
}

// service is logbook, built and not yet serving.
type service struct {
	handler http.Handler
	metrics http.Handler
	queue   *queue.Memory
	tokens  tokenSources
	worker  *capture.Worker
	tracer  *telemetry.Tracer
	logger  *slog.Logger
}

// tokenSources is one token.Source for each thing logbook does on GitHub.
type tokenSources struct {
	logs token.Source
	// checks is nil unless alert.check_run is on.
	checks token.Source
}

// close revokes the tokens logbook leaves behind, for revokeTimeout at most.
func (s tokenSources) close() {
	ctx, cancel := context.WithTimeout(context.Background(), revokeTimeout)
	defer cancel()
	s.logs.Close(ctx)
	if s.checks != nil {
		s.checks.Close(ctx)
	}
}

// build connects every component from cfg. It is the composition root.
func build(ctx context.Context, cfg *config.Settings, logger *slog.Logger) (*service, error) {
	tracer := telemetry.NoTracer()
	if cfg.Tracing.Endpoint != "" {
		// The exporter reports what it could not send here, and only here.
		otel.SetErrorHandler(otel.ErrorHandlerFunc(func(err error) { logger.Warn("traces not sent", "error", err) }))
		var err error
		if tracer, err = telemetry.Export(ctx, cfg.Tracing.Endpoint, cfg.Tracing.SampleRatio); err != nil {
			return nil, fmt.Errorf("tracing.endpoint: %w", err)
		}
	}
	tokens, err := newTokenSources(ctx, cfg, tracer, logger)
	if err != nil {
		return nil, err
	}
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
	store, err := fs.New(cfg.Storage.FS.Dir)
	if err != nil {
		return nil, fmt.Errorf("storage.fs.dir: %w", err)
	}
	scans, err := scan.New(cfg.Scan.Config(), store)
	if err != nil {
		return nil, fmt.Errorf("scan.%w", err)
	}
	scanners := make([]string, 0, len(cfg.Scan.Scanners))
	images := make([]string, 0, len(cfg.Scan.Scanners))
	for _, s := range cfg.Scan.Scanners {
		scanners = append(scanners, s.Name)
		images = append(images, s.Name+"="+s.Image)
	}
	measured := metrics.New(scanners, scans.Backlog)
	alerts, err := alert.New(alert.Config{
		Metrics:   measured,
		Logger:    logger,
		CheckRuns: tokens.checks,
		APIURL:    cfg.GitHub.APIURL,
		Tracer:    tracer,
	})
	if err != nil {
		return nil, err
	}
	worker, err := capture.New(capture.Config{
		Queue:       q,
		Tokens:      tokens.logs,
		Sink:        store,
		Scans:       scans,
		Alerts:      alerts,
		APIURL:      cfg.GitHub.APIURL,
		StopTimeout: cfg.Server.ShutdownTimeout,
		Logger:      logger,
		Tracer:      tracer,
	})
	if err != nil {
		return nil, err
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
		"storage_fs_dir", cfg.Storage.FS.Dir,
		"scanners", images,
		"scan_decode", cfg.Scan.Decode,
		"check_runs", cfg.Alert.CheckRun.Enabled,
		"tracing_endpoint", cfg.Tracing.Endpoint,
	)
	metricsMux := http.NewServeMux()
	metricsMux.Handle("GET /metrics", measured.Handler())
	return &service{handler: mux, metrics: metricsMux, queue: q, tokens: tokens, worker: worker, tracer: tracer, logger: logger}, nil
}

// newTokenSources builds the installation token sources cfg chooses. For the
// App, it signs one JWT before returning, so a key that cannot sign stops the
// start instead of the first capture.
func newTokenSources(ctx context.Context, cfg *config.Settings, tracer *telemetry.Tracer, logger *slog.Logger) (tokenSources, error) {
	var sources tokenSources
	switch cfg.Token.Source {
	case config.TokenSourceApp:
		app := cfg.Token.App
		signer, err := newSigner(app)
		if err != nil {
			return sources, err
		}
		issuer, issuedAs := ghkit.AppID(app.ID), "app_id="+strconv.FormatInt(app.ID, 10)
		if app.ClientID != "" {
			issuer, issuedAs = ghkit.ClientID(app.ClientID), "client_id="+app.ClientID
		}
		hooks := ghkit.AuditTrace(logger)
		tracer.TraceTokens(hooks)
		ghApp, err := ghkit.New(issuer, signer,
			ghkit.WithBaseURL(cfg.GitHub.APIURL),
			ghkit.WithHTTPClient(&http.Client{Timeout: githubTimeout}),
			ghkit.WithTrace(hooks))
		if err != nil {
			return sources, fmt.Errorf("token.app with github.api_url %q: %w", cfg.GitHub.APIURL, err)
		}
		primeCtx, cancel := context.WithTimeout(ctx, primeTimeout)
		defer cancel()
		if err := ghApp.Prime(primeCtx); err != nil {
			return sources, fmt.Errorf("token.app: the App key cannot sign: %w", err)
		}
		if sources.logs, err = token.NewAppSource(ghApp, token.ReadLogs, nil); err != nil {
			return sources, fmt.Errorf("token.app: %w", err)
		}
		if cfg.Alert.CheckRun.Enabled {
			if sources.checks, err = token.NewAppSource(ghApp, token.WriteChecks, nil); err != nil {
				return sources, fmt.Errorf("alert.check_run: %w", err)
			}
		}
		logger.Info("token source ready", "source", config.TokenSourceApp, "issuer", issuedAs, "github_api_url", cfg.GitHub.APIURL)
		return sources, nil
	case config.TokenSourceSTS:
		sts := cfg.Token.STS
		subjects, err := token.NewSubjectTokens(sts.TokenDir)
		if err != nil {
			return sources, fmt.Errorf("token.sts.token_dir: %w", err)
		}
		stsConfig := token.STSConfig{
			URL:        sts.URL,
			Identity:   sts.Identity,
			Permission: token.ReadLogs,
			App:        sts.App,
			Subjects:   subjects,
			APIURL:     cfg.GitHub.APIURL,
			Client:     &http.Client{Timeout: githubTimeout},
			Logger:     logger,
		}
		if sources.logs, err = token.NewSTSSource(stsConfig); err != nil {
			return sources, fmt.Errorf("token.sts: %w", err)
		}
		if cfg.Alert.CheckRun.Enabled {
			stsConfig.Identity, stsConfig.Permission = cfg.Alert.CheckRun.STSIdentity, token.WriteChecks
			if sources.checks, err = token.NewSTSSource(stsConfig); err != nil {
				return sources, fmt.Errorf("alert.check_run.sts_identity: %w", err)
			}
		}
		logger.Info("token source ready", "source", config.TokenSourceSTS, "sts_url", sts.URL, "identity", sts.Identity, "github_api_url", cfg.GitHub.APIURL)
		return sources, nil
	default:
		// config.Validate refuses any other value; this keeps a new one
		// from passing silently.
		return sources, fmt.Errorf("token.source %q has no implementation", cfg.Token.Source)
	}
}

// newSigner returns the App key's signer: a mounted PEM, or a key in Azure
// Key Vault that never leaves the vault.
func newSigner(app config.AppTokenConfig) (ghkit.Signer, error) {
	if app.PrivateKeyFile != "" {
		pemBytes, err := os.ReadFile(app.PrivateKeyFile)
		if err != nil {
			return nil, fmt.Errorf("token.app.private_key_file: %w", err)
		}
		signer, err := ghkit.NewPEMSigner(pemBytes)
		clear(pemBytes)
		if err != nil {
			return nil, fmt.Errorf("token.app.private_key_file %s: %w", app.PrivateKeyFile, err)
		}
		return signer, nil
	}
	key, err := azure.NewKey(azure.Config{
		KeyID:     app.KeyVault.KeyID,
		ClientID:  app.KeyVault.ClientID,
		TenantID:  app.KeyVault.TenantID,
		TokenFile: app.KeyVault.TokenFile,
	})
	if err != nil {
		return nil, fmt.Errorf("token.app.key_vault: %w", err)
	}
	return key, nil
}

// serve answers on ln, and on metricsLn for the metrics, and stores logs until
// ctx ends. It then stops taking requests and jobs, waits up to
// shutdownTimeout for those in flight, and stops the metrics last.
func (s *service) serve(ctx context.Context, ln, metricsLn net.Listener, shutdownTimeout time.Duration) error {
	ctx, stop := context.WithCancel(ctx)
	captured := make(chan struct{})
	go func() {
		defer close(captured)
		s.worker.Run(ctx)
	}()
	defer func() {
		stop()
		<-captured
		s.drop()
		s.tokens.close()
		flushCtx, cancel := context.WithTimeout(context.Background(), flushTimeout)
		defer cancel()
		if err := s.tracer.Shutdown(flushCtx); err != nil {
			s.logger.Warn("traces not sent", "error", err)
		}
	}()

	srv, metricsSrv := s.server(s.handler), s.server(s.metrics)
	served, metricsServed := make(chan error, 1), make(chan error, 1)
	go func() { metricsServed <- metricsSrv.Serve(metricsLn) }()
	defer func() { _ = metricsSrv.Close() }()
	go func() { served <- srv.Serve(ln) }()
	s.logger.Info("logbook listening", "addr", ln.Addr().String(), "metrics_addr", metricsLn.Addr().String())

	select {
	case err := <-served:
		return fmt.Errorf("serving: %w", err)
	case err := <-metricsServed:
		_ = srv.Close()
		return fmt.Errorf("serving the metrics: %w", err)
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
	<-captured
	s.drop()
	s.logger.Info("logbook stopped")
	return nil
}

// drop names each job the queue still holds once the worker has stopped. The
// queue has no storage until a Postgres queue: these must be redelivered.
func (s *service) drop() {
	ctx, n := context.Background(), 0
	for s.queue.Len() > 0 {
		j, err := s.queue.Dequeue(ctx)
		if err != nil {
			s.logger.Error("queued jobs not named", "jobs", s.queue.Len(), "error", err)
			break
		}
		if s.worker.Drop(ctx, j) {
			n++
		}
	}
	if n > 0 {
		s.logger.Warn("queued jobs dropped at stop", "jobs", n)
	}
}

func (s *service) server(h http.Handler) *http.Server {
	return &http.Server{
		Handler:           h,
		ReadHeaderTimeout: readHeaderTimeout,
		ReadTimeout:       readTimeout,
		WriteTimeout:      writeTimeout,
		IdleTimeout:       idleTimeout,
		ErrorLog:          slog.NewLogLogger(s.logger.Handler(), slog.LevelWarn),
	}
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
