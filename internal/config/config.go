// Package config loads logbook's settings once at startup: defaults, then an
// optional YAML file decoded strictly, then LOGBOOK_<SECTION>_<FIELD>
// environment variables, then validation (configuration/1). Any error stops
// the start, and names the field, the allowed values and the value received.
// Secrets arrive as file paths only (configuration/5).
package config

import (
	"bytes"
	"errors"
	"fmt"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/depthmark/ci-logbook/internal/runner"
	"github.com/depthmark/ci-logbook/internal/scan"
	"github.com/depthmark/ci-logbook/internal/yamlstrict"
)

const (
	// defaultMaxBodyBytes is the 1 MiB cap task 0001 chose: a workflow_job
	// delivery is a few KB.
	defaultMaxBodyBytes = 1 << 20
	// minMaxBodyBytes and maxMaxBodyBytes bound the cap. GitHub caps a
	// delivery at 25 MB, so a larger cap only lets a forged body cost more.
	minMaxBodyBytes = 1 << 10
	maxMaxBodyBytes = 25 << 20

	// maxSecretBytes caps a webhook secret file. GitHub accepts far shorter
	// secrets; a larger file is a wrong path, not a secret.
	maxSecretBytes = 4 << 10

	// maxShutdownTimeout bounds how long a stop waits for requests in flight.
	maxShutdownTimeout = 5 * time.Minute

	// maxQueueCapacity mirrors queue.NewMemory's bound.
	maxQueueCapacity = 1_000_000
)

// ErrInvalid marks a configuration that does not load.
var ErrInvalid = errors.New("invalid configuration")

// Settings is logbook's configuration.
type Settings struct {
	Server  ServerConfig  `yaml:"server"`
	Webhook WebhookConfig `yaml:"webhook"`
	Policy  PolicyConfig  `yaml:"policy"`
	Runner  RunnerConfig  `yaml:"runner"`
	Queue   QueueConfig   `yaml:"queue"`
	GitHub  GitHubConfig  `yaml:"github"`
	Token   TokenConfig   `yaml:"token"`
	Storage StorageConfig `yaml:"storage"`
	Scan    ScanConfig    `yaml:"scan"`
	Alert   AlertConfig   `yaml:"alert"`
	Metrics MetricsConfig `yaml:"metrics"`
	Tracing TracingConfig `yaml:"tracing"`
}

// TracingConfig is where the trace of each job goes.
type TracingConfig struct {
	// Endpoint is the collector's OTLP over HTTP address, such as
	// http://tempo.monitoring:4318. Empty, the default, traces nothing. A
	// header the collector needs goes in OTEL_EXPORTER_OTLP_HEADERS, which
	// the exporter reads.
	Endpoint string `yaml:"endpoint"`
	// SampleRatio is the share of the jobs traced, over 0 and up to 1.
	SampleRatio float64 `yaml:"sample_ratio"`
}

// MetricsConfig is the GET /metrics listener, apart from the server's so that
// a route to the webhook never exposes it.
type MetricsConfig struct {
	Port int `yaml:"port"`
}

// AlertConfig is who learns of a secret found in a job log, beside the
// operator, who always does.
type AlertConfig struct {
	CheckRun CheckRunConfig `yaml:"check_run"`
}

// CheckRunConfig is the check run a job with a finding gets. It is off by
// default, since it needs checks: write.
type CheckRunConfig struct {
	Enabled bool `yaml:"enabled"`
	// STSIdentity is the github-sts trust policy that allows checks: write.
	// Required with token.source sts, and apart from token.sts.identity.
	STSIdentity string `yaml:"sts_identity"`
}

// ScanConfig is the secret scanners that read each stored log. The list is
// YAML only, as runner.classes is.
type ScanConfig struct {
	// SpoolDir is the folder the scanners read logs from. Required with a
	// scanner.
	SpoolDir string `yaml:"spool_dir"`
	// Timeout bounds the scan of one log.
	Timeout time.Duration `yaml:"timeout"`
	// Decode has the scanners read what a log hides as hex or as numbers.
	Decode bool `yaml:"decode"`
	// Scanners may be empty: no log is then scanned.
	Scanners []ScannerConfig `yaml:"scanners"`
}

// ScannerConfig is one scanner container, which logbook does not start.
type ScannerConfig struct {
	Name    string `yaml:"name"`
	Version string `yaml:"version"`
	// Image is what the container runs, by @sha256: digest.
	Image string `yaml:"image"`
	// ResultsDir is the folder this scanner alone answers in.
	ResultsDir string `yaml:"results_dir"`
}

// StorageConfig is where job logs are stored.
type StorageConfig struct {
	FS FSStorageConfig `yaml:"fs"`
}

// FSStorageConfig stores logs as files in one folder.
type FSStorageConfig struct {
	// Dir is that folder, such as the mount of a PersistentVolumeClaim. It
	// must exist. Required.
	Dir string `yaml:"dir"`
}

// GitHubConfig is the GitHub instance logbook reads logs from.
type GitHubConfig struct {
	// APIURL is the REST API: https://api.github.com, or
	// https://HOST/api/v3 on GitHub Enterprise Server.
	APIURL string `yaml:"api_url"`
}

// Token sources.
const (
	TokenSourceApp = "app"
	TokenSourceSTS = "sts"
)

// TokenConfig chooses where installation tokens come from. Source has no
// default: who holds the App key is the operator's decision.
type TokenConfig struct {
	Source string         `yaml:"source"`
	App    AppTokenConfig `yaml:"app"`
	STS    STSTokenConfig `yaml:"sts"`
}

// AppTokenConfig is logbook's own GitHub App. Set ID or ClientID, and
// PrivateKeyFile or KeyVault.KeyID.
type AppTokenConfig struct {
	ID             int64          `yaml:"id"`
	ClientID       string         `yaml:"client_id"`
	PrivateKeyFile string         `yaml:"private_key_file"`
	KeyVault       KeyVaultConfig `yaml:"key_vault"`
}

// KeyVaultConfig is an App key in Azure Key Vault, signed with as one
// workload identity; go-ghkit/azure checks each field.
type KeyVaultConfig struct {
	KeyID     string `yaml:"key_id"`
	ClientID  string `yaml:"client_id"`
	TenantID  string `yaml:"tenant_id"`
	TokenFile string `yaml:"token_file"`
}

// STSTokenConfig is the github-sts broker.
type STSTokenConfig struct {
	URL      string `yaml:"url"`
	Identity string `yaml:"identity"`
	App      string `yaml:"app"`
	// TokenDir is the folder of the ServiceAccount tokens logbook shows
	// github-sts, one file each. Every one is shown once.
	TokenDir string `yaml:"token_dir"`
}

// ServerConfig is the HTTP server.
type ServerConfig struct {
	Host            string        `yaml:"host"`
	Port            int           `yaml:"port"`
	LogLevel        string        `yaml:"log_level"`
	ShutdownTimeout time.Duration `yaml:"shutdown_timeout"`
}

// WebhookConfig is the POST /webhook endpoint.
type WebhookConfig struct {
	// SecretFile holds the webhook secret GitHub signs with. Required.
	SecretFile string `yaml:"secret_file"`
	// NextSecretFile holds the secret that replaces it, during a rotation.
	NextSecretFile string `yaml:"next_secret_file"`
	// MaxBodyBytes caps a delivery's body.
	MaxBodyBytes int64 `yaml:"max_body_bytes"`
}

// PolicyConfig is the capture policy.
type PolicyConfig struct {
	// File is the logbook/v1 CapturePolicy file. Required.
	File string `yaml:"file"`
}

// RunnerConfig names runner classes the built-in rules cannot tell apart.
// It is YAML only: an environment variable form would be unreadable.
type RunnerConfig struct {
	Classes []RunnerClassConfig `yaml:"classes"`
}

// RunnerClassConfig is one runner class mapping, tried in file order.
type RunnerClassConfig struct {
	Name   string   `yaml:"name"`
	Labels []string `yaml:"labels"`
	Groups []string `yaml:"groups"`
}

// QueueConfig is the in-memory capture queue.
type QueueConfig struct {
	Capacity int `yaml:"capacity"`
}

func defaults() *Settings {
	return &Settings{
		Server: ServerConfig{
			Host:            "0.0.0.0",
			Port:            8080,
			LogLevel:        "info",
			ShutdownTimeout: 15 * time.Second,
		},
		Webhook: WebhookConfig{MaxBodyBytes: defaultMaxBodyBytes},
		Queue:   QueueConfig{Capacity: 10_000},
		GitHub:  GitHubConfig{APIURL: "https://api.github.com"},
		Scan:    ScanConfig{Timeout: 10 * time.Minute, Decode: true},
		Metrics: MetricsConfig{Port: 9090},
		Tracing: TracingConfig{SampleRatio: 1},
	}
}

// Load returns the settings from the file at path, which may be empty, and
// the environment.
func Load(path string) (*Settings, error) {
	cfg := defaults()
	if path != "" {
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("reading configuration file: %w", err)
		}
		if err := yamlstrict.Decode(data, cfg); err != nil {
			return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, path, err)
		}
	}
	if err := applyEnv(cfg); err != nil {
		return nil, err
	}
	if err := cfg.Validate(); err != nil {
		return nil, err
	}
	return cfg, nil
}

// applyEnv overrides each setting whose LOGBOOK_ variable is set and not
// empty.
func applyEnv(cfg *Settings) error {
	strs := []struct {
		name string
		dst  *string
	}{
		{"LOGBOOK_SERVER_HOST", &cfg.Server.Host},
		{"LOGBOOK_SERVER_LOG_LEVEL", &cfg.Server.LogLevel},
		{"LOGBOOK_WEBHOOK_SECRET_FILE", &cfg.Webhook.SecretFile},
		{"LOGBOOK_WEBHOOK_NEXT_SECRET_FILE", &cfg.Webhook.NextSecretFile},
		{"LOGBOOK_POLICY_FILE", &cfg.Policy.File},
		{"LOGBOOK_GITHUB_API_URL", &cfg.GitHub.APIURL},
		{"LOGBOOK_TOKEN_SOURCE", &cfg.Token.Source},
		{"LOGBOOK_TOKEN_APP_CLIENT_ID", &cfg.Token.App.ClientID},
		{"LOGBOOK_TOKEN_APP_PRIVATE_KEY_FILE", &cfg.Token.App.PrivateKeyFile},
		{"LOGBOOK_TOKEN_APP_KEY_VAULT_KEY_ID", &cfg.Token.App.KeyVault.KeyID},
		{"LOGBOOK_TOKEN_APP_KEY_VAULT_CLIENT_ID", &cfg.Token.App.KeyVault.ClientID},
		{"LOGBOOK_TOKEN_APP_KEY_VAULT_TENANT_ID", &cfg.Token.App.KeyVault.TenantID},
		{"LOGBOOK_TOKEN_APP_KEY_VAULT_TOKEN_FILE", &cfg.Token.App.KeyVault.TokenFile},
		{"LOGBOOK_TOKEN_STS_URL", &cfg.Token.STS.URL},
		{"LOGBOOK_TOKEN_STS_IDENTITY", &cfg.Token.STS.Identity},
		{"LOGBOOK_TOKEN_STS_APP", &cfg.Token.STS.App},
		{"LOGBOOK_TOKEN_STS_TOKEN_DIR", &cfg.Token.STS.TokenDir},
		{"LOGBOOK_STORAGE_FS_DIR", &cfg.Storage.FS.Dir},
		{"LOGBOOK_SCAN_SPOOL_DIR", &cfg.Scan.SpoolDir},
		{"LOGBOOK_ALERT_CHECK_RUN_STS_IDENTITY", &cfg.Alert.CheckRun.STSIdentity},
		{"LOGBOOK_TRACING_ENDPOINT", &cfg.Tracing.Endpoint},
	}
	for _, s := range strs {
		if v := os.Getenv(s.name); v != "" {
			*s.dst = v
		}
	}
	// The Azure workload identity webhook projects the token and names its
	// path in this variable; an explicit setting still wins.
	if cfg.Token.App.KeyVault.KeyID != "" && cfg.Token.App.KeyVault.TokenFile == "" {
		cfg.Token.App.KeyVault.TokenFile = os.Getenv("AZURE_FEDERATED_TOKEN_FILE")
	}
	if v := os.Getenv("LOGBOOK_TOKEN_APP_ID"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("%w: LOGBOOK_TOKEN_APP_ID must be a whole number (got %q)", ErrInvalid, v)
		}
		cfg.Token.App.ID = n
	}
	if err := envInt("LOGBOOK_SERVER_PORT", &cfg.Server.Port); err != nil {
		return err
	}
	if err := envInt("LOGBOOK_QUEUE_CAPACITY", &cfg.Queue.Capacity); err != nil {
		return err
	}
	if err := envInt("LOGBOOK_METRICS_PORT", &cfg.Metrics.Port); err != nil {
		return err
	}
	if err := envBool("LOGBOOK_ALERT_CHECK_RUN_ENABLED", &cfg.Alert.CheckRun.Enabled); err != nil {
		return err
	}
	if err := envBool("LOGBOOK_SCAN_DECODE", &cfg.Scan.Decode); err != nil {
		return err
	}
	if v := os.Getenv("LOGBOOK_TRACING_SAMPLE_RATIO"); v != "" {
		ratio, err := strconv.ParseFloat(v, 64)
		if err != nil {
			return fmt.Errorf("%w: LOGBOOK_TRACING_SAMPLE_RATIO must be a number such as 0.1 (got %q)", ErrInvalid, v)
		}
		cfg.Tracing.SampleRatio = ratio
	}
	if v := os.Getenv("LOGBOOK_WEBHOOK_MAX_BODY_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("%w: LOGBOOK_WEBHOOK_MAX_BODY_BYTES must be a whole number of bytes (got %q)", ErrInvalid, v)
		}
		cfg.Webhook.MaxBodyBytes = n
	}
	if err := envDuration("LOGBOOK_SERVER_SHUTDOWN_TIMEOUT", &cfg.Server.ShutdownTimeout); err != nil {
		return err
	}
	return envDuration("LOGBOOK_SCAN_TIMEOUT", &cfg.Scan.Timeout)
}

func envDuration(name string, dst *time.Duration) error {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	d, err := time.ParseDuration(v)
	if err != nil {
		return fmt.Errorf("%w: %s must be a duration such as 15s (got %q)", ErrInvalid, name, v)
	}
	*dst = d
	return nil
}

func envBool(name string, dst *bool) error {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	b, err := strconv.ParseBool(v)
	if err != nil {
		return fmt.Errorf("%w: %s must be true or false (got %q)", ErrInvalid, name, v)
	}
	*dst = b
	return nil
}

func envInt(name string, dst *int) error {
	v := os.Getenv(name)
	if v == "" {
		return nil
	}
	n, err := strconv.Atoi(v)
	if err != nil {
		return fmt.Errorf("%w: %s must be a whole number (got %q)", ErrInvalid, name, v)
	}
	*dst = n
	return nil
}

func (t TracingConfig) validate() error {
	// Written so that NaN is refused too.
	if inRange := t.SampleRatio > 0 && t.SampleRatio <= 1; !inRange {
		return fmt.Errorf("%w: tracing.sample_ratio must be over 0 and up to 1 (got %v): to trace nothing, leave tracing.endpoint empty", ErrInvalid, t.SampleRatio)
	}
	if t.Endpoint == "" {
		return nil
	}
	u, err := url.Parse(t.Endpoint)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
		// The address is not repeated: it may hold a password.
		return fmt.Errorf("%w: tracing.endpoint must be an http or https URL such as http://tempo.monitoring:4318, with no user, query or fragment", ErrInvalid)
	}
	return nil
}

// Validate refuses settings logbook cannot start with.
func (s *Settings) Validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
	}
	switch {
	case s.Server.Port < 1 || s.Server.Port > 65535:
		return invalid("server.port must be between 1 and 65535 (got %d)", s.Server.Port)
	case s.Metrics.Port < 1 || s.Metrics.Port > 65535 || s.Metrics.Port == s.Server.Port:
		return invalid("metrics.port must be between 1 and 65535, and not server.port (got %d)", s.Metrics.Port)
	case !validLogLevel(s.Server.LogLevel):
		return invalid(`server.log_level must be "debug", "info", "warn" or "error" (got %q)`, s.Server.LogLevel)
	case s.Server.ShutdownTimeout < time.Second || s.Server.ShutdownTimeout > maxShutdownTimeout:
		return invalid("server.shutdown_timeout must be between 1s and %s (got %s)", maxShutdownTimeout, s.Server.ShutdownTimeout)
	case s.Webhook.SecretFile == "":
		return invalid("webhook.secret_file is required: the path of the webhook secret GitHub signs deliveries with")
	case s.Webhook.NextSecretFile != "" && s.Webhook.NextSecretFile == s.Webhook.SecretFile:
		return invalid("webhook.next_secret_file must differ from webhook.secret_file (both %q)", s.Webhook.SecretFile)
	case s.Webhook.MaxBodyBytes < minMaxBodyBytes || s.Webhook.MaxBodyBytes > maxMaxBodyBytes:
		return invalid("webhook.max_body_bytes must be between %d and %d (got %d)", minMaxBodyBytes, maxMaxBodyBytes, s.Webhook.MaxBodyBytes)
	case s.Policy.File == "":
		return invalid("policy.file is required: the path of the logbook/v1 CapturePolicy file")
	case !filepath.IsAbs(s.Storage.FS.Dir):
		return invalid("storage.fs.dir is required: the absolute path of the folder job logs are stored in (got %q)", s.Storage.FS.Dir)
	case s.Queue.Capacity < 1 || s.Queue.Capacity > maxQueueCapacity:
		return invalid("queue.capacity must be between 1 and %d (got %d)", maxQueueCapacity, s.Queue.Capacity)
	}
	if _, err := runner.NewClassifier(s.Runner.Mappings()); err != nil {
		return invalid("runner.classes%w", err)
	}
	if err := s.Scan.Config().Validate(); err != nil {
		return invalid("scan.%w", err)
	}
	if s.GitHub.APIURL == "" {
		return invalid("github.api_url is required")
	}
	if err := s.Token.validate(); err != nil {
		return err
	}
	if err := s.Tracing.validate(); err != nil {
		return err
	}
	if checks := s.Alert.CheckRun; checks.Enabled && s.Token.Source == TokenSourceSTS &&
		(checks.STSIdentity == "" || checks.STSIdentity == s.Token.STS.Identity) {
		return invalid("alert.check_run.sts_identity is required with token.source sts, and must differ from token.sts.identity: what reads the logs must not write (got %q)", checks.STSIdentity)
	}
	return nil
}

// validate checks the chosen source's settings. go-ghkit, go-ghkit/azure
// and internal/token check the values themselves at startup, naming the
// setting through the caller.
func (t TokenConfig) validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
	}
	switch t.Source {
	case TokenSourceApp:
		app := t.App
		switch {
		case app.ID == 0 && app.ClientID == "":
			return invalid("token.app.id or token.app.client_id is required")
		case app.ID != 0 && app.ClientID != "":
			return invalid("set token.app.id or token.app.client_id, not both")
		case app.ID < 0:
			return invalid("token.app.id must be positive (got %d)", app.ID)
		case app.PrivateKeyFile == "" && app.KeyVault.KeyID == "":
			return invalid("token.app.private_key_file or token.app.key_vault.key_id is required")
		case app.PrivateKeyFile != "" && app.KeyVault.KeyID != "":
			return invalid("set token.app.private_key_file or token.app.key_vault.key_id, not both")
		}
	case TokenSourceSTS:
		switch {
		case t.STS.URL == "":
			return invalid("token.sts.url is required")
		case t.STS.Identity == "":
			return invalid("token.sts.identity is required: the trust policy github-sts selects")
		case t.STS.TokenDir == "":
			return invalid("token.sts.token_dir is required: the folder of the ServiceAccount tokens logbook shows github-sts")
		}
	default:
		return invalid(`token.source must be "app" or "sts" (got %q)`, t.Source)
	}
	return nil
}

func validLogLevel(level string) bool {
	switch level {
	case "debug", "info", "warn", "error":
		return true
	}
	return false
}

// Mappings returns the runner class mappings in file order.
func (r RunnerConfig) Mappings() []runner.Mapping {
	out := make([]runner.Mapping, 0, len(r.Classes))
	for _, c := range r.Classes {
		out = append(out, runner.Mapping{Class: c.Name, Labels: c.Labels, Groups: c.Groups})
	}
	return out
}

// Config returns the settings of the scan package.
func (s ScanConfig) Config() scan.Config {
	out := scan.Config{SpoolDir: s.SpoolDir, Timeout: s.Timeout, Decode: s.Decode}
	for _, c := range s.Scanners {
		out.Scanners = append(out.Scanners, scan.Scanner{Name: c.Name, Version: c.Version, Image: c.Image, ResultsDir: c.ResultsDir})
	}
	return out
}

// Secrets reads the webhook secrets: the current one, then the next one when
// a rotation is under way. It drops the line ending a file may end with, and
// refuses an unreadable, empty or oversize file, naming the setting but never
// the content.
func (w WebhookConfig) Secrets() ([][]byte, error) {
	current, err := readSecret("webhook.secret_file", w.SecretFile)
	if err != nil {
		return nil, err
	}
	secrets := [][]byte{current}
	if w.NextSecretFile != "" {
		next, err := readSecret("webhook.next_secret_file", w.NextSecretFile)
		if err != nil {
			return nil, err
		}
		secrets = append(secrets, next)
	}
	return secrets, nil
}

func readSecret(field, path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("%w: %s: %w", ErrInvalid, field, err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSecretBytes+1))
	if err != nil {
		return nil, fmt.Errorf("%w: %s: reading %s: %w", ErrInvalid, field, path, err)
	}
	if len(data) > maxSecretBytes {
		return nil, fmt.Errorf("%w: %s: %s is over %d bytes, so it is not a webhook secret", ErrInvalid, field, path, maxSecretBytes)
	}
	data = bytes.TrimRight(data, "\r\n")
	if len(data) == 0 {
		return nil, fmt.Errorf("%w: %s: %s holds an empty secret", ErrInvalid, field, path)
	}
	return data, nil
}
