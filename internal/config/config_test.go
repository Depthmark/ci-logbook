package config

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/depthmark/ci-logbook/internal/scan"
)

func writeFile(t *testing.T, name, content string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

const minimal = "webhook:\n  secret_file: /run/secrets/webhook\npolicy:\n  file: /etc/logbook/policy.yaml\ntoken:\n  source: sts\n  sts:\n    url: https://sts.example.com\n    identity: capture\n    token_dir: /var/run/secrets/tokens\nstorage:\n  fs:\n    dir: /var/lib/ci-logbook\n"

func TestLoad_DefaultsFileThenEnvironment(t *testing.T) {
	path := writeFile(t, "logbook.yaml", minimal+`server:
  port: 9000
  log_level: debug
runner:
  classes:
    - name: arc
      labels: ["arc-*"]
    - name: larger
      groups: [larger-runners]
`)
	t.Setenv("LOGBOOK_SERVER_PORT", "9100")
	t.Setenv("LOGBOOK_WEBHOOK_NEXT_SECRET_FILE", "/run/secrets/webhook-next")
	t.Setenv("LOGBOOK_SERVER_SHUTDOWN_TIMEOUT", "30s")
	cfg, err := Load(path)
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Server.Port != 9100 {
		t.Errorf("port: got %d, want 9100 from the environment", cfg.Server.Port)
	}
	if cfg.Server.LogLevel != "debug" {
		t.Errorf("log_level: got %q, want debug from the file", cfg.Server.LogLevel)
	}
	if cfg.Server.ShutdownTimeout != 30*time.Second {
		t.Errorf("shutdown_timeout: got %s, want 30s", cfg.Server.ShutdownTimeout)
	}
	if cfg.Webhook.MaxBodyBytes != 1<<20 || cfg.Queue.Capacity != 10_000 || cfg.Server.Host != "0.0.0.0" {
		t.Errorf("defaults: got %+v %+v %q", cfg.Webhook, cfg.Queue, cfg.Server.Host)
	}
	if cfg.Webhook.NextSecretFile != "/run/secrets/webhook-next" {
		t.Errorf("next_secret_file: got %q", cfg.Webhook.NextSecretFile)
	}
	if got := cfg.Runner.Mappings(); len(got) != 2 || got[0].Class != "arc" || got[1].Groups[0] != "larger-runners" {
		t.Errorf("mappings: got %+v", got)
	}
}

func TestLoad_EnvironmentOnly(t *testing.T) {
	t.Setenv("LOGBOOK_WEBHOOK_SECRET_FILE", "/run/secrets/webhook")
	t.Setenv("LOGBOOK_POLICY_FILE", "/etc/logbook/policy.yaml")
	t.Setenv("LOGBOOK_WEBHOOK_MAX_BODY_BYTES", "4096")
	t.Setenv("LOGBOOK_QUEUE_CAPACITY", "5")
	t.Setenv("LOGBOOK_STORAGE_FS_DIR", "/var/lib/ci-logbook")
	t.Setenv("LOGBOOK_TOKEN_SOURCE", "app")
	t.Setenv("LOGBOOK_TOKEN_APP_ID", "12345")
	t.Setenv("LOGBOOK_TOKEN_APP_PRIVATE_KEY_FILE", "/run/secrets/app.pem")
	cfg, err := Load("")
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Token.App.ID != 12345 || cfg.Token.App.PrivateKeyFile != "/run/secrets/app.pem" || cfg.GitHub.APIURL != "https://api.github.com" {
		t.Fatalf("got token %+v, github %+v", cfg.Token, cfg.GitHub)
	}
	if cfg.Webhook.MaxBodyBytes != 4096 || cfg.Queue.Capacity != 5 || cfg.Storage.FS.Dir != "/var/lib/ci-logbook" {
		t.Fatalf("got %+v %+v %+v", cfg.Webhook, cfg.Queue, cfg.Storage)
	}
}

func TestLoad_Rejected(t *testing.T) {
	tests := []struct {
		name string
		file string
		env  map[string]string
		want string
	}{
		{name: "unknown key", file: minimal + "webhooks: {}\n", want: "field webhooks not found"},
		{name: "unknown nested key", file: minimal + "server:\n  timeout: 5s\n", want: "field timeout not found"},
		{name: "second document", file: minimal + "---\n" + minimal, want: "only one YAML document"},
		{name: "no secret file", file: "policy:\n  file: /p.yaml\n", want: "webhook.secret_file is required"},
		{name: "no policy file", file: "webhook:\n  secret_file: /s\n", want: "policy.file is required"},
		{name: "no storage", file: base, want: "storage.fs.dir is required"},
		{name: "relative storage", file: base + "storage:\n  fs:\n    dir: logs\n", want: `(got "logs")`},
		{name: "same secret twice", file: minimal + "", env: map[string]string{"LOGBOOK_WEBHOOK_NEXT_SECRET_FILE": "/run/secrets/webhook"}, want: "must differ"},
		{name: "port out of range", file: minimal + "server:\n  port: 70000\n", want: "server.port must be between 1 and 65535 (got 70000)"},
		{name: "log level", file: minimal + "server:\n  log_level: verbose\n", want: `server.log_level must be "debug", "info", "warn" or "error" (got "verbose")`},
		{name: "shutdown timeout", file: minimal + "server:\n  shutdown_timeout: 0s\n", want: "server.shutdown_timeout must be between 1s and 5m0s (got 0s)"},
		{name: "body cap too small", file: "policy:\n  file: /p.yaml\nwebhook:\n  secret_file: /s\n  max_body_bytes: 10\n", want: "webhook.max_body_bytes must be between 1024 and 26214400 (got 10)"},
		{name: "body cap over GitHub's", file: minimal, env: map[string]string{"LOGBOOK_WEBHOOK_MAX_BODY_BYTES": "26214401"}, want: "(got 26214401)"},
		{name: "queue capacity", file: minimal + "queue:\n  capacity: 0\n", want: "queue.capacity must be between 1 and 1000000 (got 0)"},
		{name: "runner class", file: minimal + "runner:\n  classes:\n    - name: Larger\n      labels: [x]\n", want: `runner.classes[0]: invalid runner class mapping: name must match`},
		{name: "runner class without keys", file: minimal + "runner:\n  classes:\n    - name: larger\n", want: "neither labels nor groups"},
		{name: "port not a number", file: minimal, env: map[string]string{"LOGBOOK_SERVER_PORT": "http"}, want: `LOGBOOK_SERVER_PORT must be a whole number (got "http")`},
		{name: "duration not a duration", file: minimal, env: map[string]string{"LOGBOOK_SERVER_SHUTDOWN_TIMEOUT": "soon"}, want: `LOGBOOK_SERVER_SHUTDOWN_TIMEOUT must be a duration`},
		{name: "body cap not a number", file: minimal, env: map[string]string{"LOGBOOK_WEBHOOK_MAX_BODY_BYTES": "1MiB"}, want: "LOGBOOK_WEBHOOK_MAX_BODY_BYTES must be a whole number"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			_, err := Load(writeFile(t, "logbook.yaml", tt.file))
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestLoad_Scanners(t *testing.T) {
	const digest = "@sha256:0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef"
	scanners := func(image string) string {
		return minimal + "scan:\n  scanners:\n    - name: gitleaks\n      version: 8.30.1\n      image: " + image + "\n      results_dir: /results/gitleaks\n"
	}
	t.Setenv("LOGBOOK_SCAN_SPOOL_DIR", "/spool")
	cfg, err := Load(writeFile(t, "logbook.yaml", scanners("example.com/gitleaks"+digest)))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	got := cfg.Scan.Config()
	if got.SpoolDir != "/spool" || got.Timeout != 10*time.Minute || !got.Decode || len(got.Scanners) != 1 {
		t.Fatalf("got %+v", got)
	}
	if want := (scan.Scanner{Name: "gitleaks", Version: "8.30.1", Image: "example.com/gitleaks" + digest, ResultsDir: "/results/gitleaks"}); got.Scanners[0] != want {
		t.Errorf("got %+v, want %+v", got.Scanners[0], want)
	}

	if _, err := Load(writeFile(t, "logbook.yaml", scanners("example.com/gitleaks:v8"))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "scan.scanners[0].image must end with an @sha256: digest") {
		t.Errorf("image by tag: got %v", err)
	}
	if cfg, err := Load(writeFile(t, "logbook.yaml", minimal+"scan: {decode: false}\n")); err != nil || cfg.Scan.Config().Decode {
		t.Errorf("decode off in the file: got %v", err)
	}
	t.Setenv("LOGBOOK_SCAN_DECODE", "false")
	if cfg, err := Load(writeFile(t, "logbook.yaml", minimal)); err != nil || cfg.Scan.Config().Decode {
		t.Errorf("decode off in the environment: got %v", err)
	}
	t.Setenv("LOGBOOK_SCAN_DECODE", "maybe")
	if _, err := Load(""); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "LOGBOOK_SCAN_DECODE must be true or false") {
		t.Errorf("decode that is no boolean: got %v", err)
	}
	t.Setenv("LOGBOOK_SCAN_DECODE", "")
	t.Setenv("LOGBOOK_SCAN_TIMEOUT", "3h")
	if _, err := Load(writeFile(t, "logbook.yaml", scanners("example.com/gitleaks"+digest))); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "scan.timeout must be between") {
		t.Errorf("timeout from the environment: got %v", err)
	}
	t.Setenv("LOGBOOK_SCAN_TIMEOUT", "long")
	if _, err := Load(""); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "LOGBOOK_SCAN_TIMEOUT must be a duration") {
		t.Errorf("timeout that is none: got %v", err)
	}
}

func TestLoad_AlertsAndMetrics(t *testing.T) {
	cfg, err := Load(writeFile(t, "logbook.yaml", minimal))
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if cfg.Alert.CheckRun.Enabled || cfg.Metrics.Port != 9090 {
		t.Errorf("defaults: got %+v %+v, want check runs off and port 9090", cfg.Alert, cfg.Metrics)
	}
	tests := []struct {
		name string
		file string
		env  map[string]string
		want string // empty: it loads
	}{
		{name: "a second identity", file: "alert:\n  check_run:\n    enabled: true\n    sts_identity: alert\n"},
		{name: "both from the environment", env: map[string]string{"LOGBOOK_ALERT_CHECK_RUN_ENABLED": "true", "LOGBOOK_ALERT_CHECK_RUN_STS_IDENTITY": "alert"}},
		{name: "no second identity", file: "alert:\n  check_run:\n    enabled: true\n", want: "alert.check_run.sts_identity is required"},
		{name: "the identity that reads logs", file: "alert:\n  check_run:\n    enabled: true\n    sts_identity: capture\n", want: `must differ from token.sts.identity`},
		{name: "enabled is no boolean", env: map[string]string{"LOGBOOK_ALERT_CHECK_RUN_ENABLED": "maybe"}, want: "must be true or false"},
		{name: "the server's port", file: "metrics:\n  port: 8080\n", want: "metrics.port must be between 1 and 65535, and not server.port (got 8080)"},
		{name: "no port", env: map[string]string{"LOGBOOK_METRICS_PORT": "0"}, want: "(got 0)"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg, err := Load(writeFile(t, "logbook.yaml", minimal+tt.file))
			switch {
			case tt.want == "" && (err != nil || !cfg.Alert.CheckRun.Enabled || cfg.Alert.CheckRun.STSIdentity != "alert"):
				t.Fatalf("got %+v, %v, want check runs on as alert", cfg, err)
			case tt.want != "" && (!errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want)):
				t.Fatalf("got %v, want %q", err, tt.want)
			}
		})
	}
}

func TestLoad_Tracing(t *testing.T) {
	cfg, err := Load(writeFile(t, "logbook.yaml", minimal))
	if err != nil || cfg.Tracing.Endpoint != "" || cfg.Tracing.SampleRatio != 1 {
		t.Fatalf("defaults: got %+v, %v, want no collector and every job", cfg, err)
	}
	t.Setenv("LOGBOOK_TRACING_ENDPOINT", "http://tempo.monitoring:4318")
	t.Setenv("LOGBOOK_TRACING_SAMPLE_RATIO", "0.1")
	if cfg, err = Load(writeFile(t, "logbook.yaml", minimal)); err != nil || cfg.Tracing.Endpoint != "http://tempo.monitoring:4318" || cfg.Tracing.SampleRatio != 0.1 {
		t.Fatalf("got %+v, %v, want the environment's", cfg, err)
	}
	for name, env := range map[string][2]string{
		"no scheme":           {"tempo.monitoring:4318", "1"},
		"gRPC":                {"grpc://tempo.monitoring:4317", "1"},
		"no host":             {"http://", "1"},
		"a password":          {"https://user:hunter2@tempo.example.com", "1"},
		"a query":             {"https://tempo.example.com/?key=hunter2", "1"},
		"no job":              {"", "0"},
		"more than every job": {"", "1.5"},
		"not a number":        {"", "NaN"},
		"a word":              {"", "all"},
	} {
		t.Run(name, func(t *testing.T) {
			t.Setenv("LOGBOOK_TRACING_ENDPOINT", env[0])
			t.Setenv("LOGBOOK_TRACING_SAMPLE_RATIO", env[1])
			if _, err := Load(writeFile(t, "logbook.yaml", minimal)); !errors.Is(err, ErrInvalid) || strings.Contains(err.Error(), "hunter2") {
				t.Errorf("got %v, want ErrInvalid, and no password", err)
			}
		})
	}
}

func TestLoad_MissingFile(t *testing.T) {
	if _, err := Load(filepath.Join(t.TempDir(), "missing.yaml")); err == nil {
		t.Fatal("got no error, want one")
	}
}

func TestSecrets(t *testing.T) {
	current := writeFile(t, "current", "s3cret\n")
	next := writeFile(t, "next", "n3xt\r\n")
	secrets, err := WebhookConfig{SecretFile: current, NextSecretFile: next}.Secrets()
	if err != nil {
		t.Fatalf("Secrets: %v", err)
	}
	if len(secrets) != 2 || string(secrets[0]) != "s3cret" || string(secrets[1]) != "n3xt" {
		t.Fatalf("got %q, want [s3cret n3xt]", secrets)
	}
	only, err := WebhookConfig{SecretFile: current}.Secrets()
	if err != nil || len(only) != 1 {
		t.Fatalf("got %q %v, want one secret", only, err)
	}
}

func TestSecrets_Rejected(t *testing.T) {
	good := writeFile(t, "good", "s3cret")
	tests := []struct {
		name string
		cfg  WebhookConfig
		want string
	}{
		{name: "missing current", cfg: WebhookConfig{SecretFile: filepath.Join(t.TempDir(), "none")}, want: "webhook.secret_file"},
		{name: "missing next", cfg: WebhookConfig{SecretFile: good, NextSecretFile: filepath.Join(t.TempDir(), "none")}, want: "webhook.next_secret_file"},
		{name: "empty", cfg: WebhookConfig{SecretFile: writeFile(t, "empty", "\n")}, want: "holds an empty secret"},
		{name: "oversize", cfg: WebhookConfig{SecretFile: writeFile(t, "big", strings.Repeat("x", maxSecretBytes+1))}, want: "is over 4096 bytes"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := tt.cfg.Secrets()
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want ErrInvalid naming %q", err, tt.want)
			}
		})
	}
}

func TestSecrets_ErrorHoldsNoSecret(t *testing.T) {
	path := writeFile(t, "big", "TOPSECRET"+strings.Repeat("x", maxSecretBytes))
	_, err := WebhookConfig{SecretFile: path}.Secrets()
	if err == nil || strings.Contains(err.Error(), "TOPSECRET") {
		t.Fatalf("got %v, want an error without the content", err)
	}
}
