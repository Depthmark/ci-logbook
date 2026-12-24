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
	"os"
	"strconv"
	"time"

	"github.com/depthmark/ci-logbook/internal/runner"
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
	}
	for _, s := range strs {
		if v := os.Getenv(s.name); v != "" {
			*s.dst = v
		}
	}
	if err := envInt("LOGBOOK_SERVER_PORT", &cfg.Server.Port); err != nil {
		return err
	}
	if err := envInt("LOGBOOK_QUEUE_CAPACITY", &cfg.Queue.Capacity); err != nil {
		return err
	}
	if v := os.Getenv("LOGBOOK_WEBHOOK_MAX_BODY_BYTES"); v != "" {
		n, err := strconv.ParseInt(v, 10, 64)
		if err != nil {
			return fmt.Errorf("%w: LOGBOOK_WEBHOOK_MAX_BODY_BYTES must be a whole number of bytes (got %q)", ErrInvalid, v)
		}
		cfg.Webhook.MaxBodyBytes = n
	}
	if v := os.Getenv("LOGBOOK_SERVER_SHUTDOWN_TIMEOUT"); v != "" {
		d, err := time.ParseDuration(v)
		if err != nil {
			return fmt.Errorf("%w: LOGBOOK_SERVER_SHUTDOWN_TIMEOUT must be a duration such as 15s (got %q)", ErrInvalid, v)
		}
		cfg.Server.ShutdownTimeout = d
	}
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

// Validate refuses settings logbook cannot start with.
func (s *Settings) Validate() error {
	invalid := func(format string, args ...any) error {
		return fmt.Errorf("%w: "+format, append([]any{ErrInvalid}, args...)...)
	}
	switch {
	case s.Server.Port < 1 || s.Server.Port > 65535:
		return invalid("server.port must be between 1 and 65535 (got %d)", s.Server.Port)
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
	case s.Queue.Capacity < 1 || s.Queue.Capacity > maxQueueCapacity:
		return invalid("queue.capacity must be between 1 and %d (got %d)", maxQueueCapacity, s.Queue.Capacity)
	}
	if _, err := runner.NewClassifier(s.Runner.Mappings()); err != nil {
		return invalid("runner.classes%w", err)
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
