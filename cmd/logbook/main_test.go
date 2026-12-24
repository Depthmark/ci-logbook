package main

import (
	"bytes"
	"context"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/depthmark/ci-logbook/internal/config"
)

const secret = "main-test-secret"

const goodPolicy = `apiVersion: logbook/v1
kind: CapturePolicy
rules:
  - name: hosted-raw
    enforced: true
    match:
      runner.class: github-hosted
    capture: { mode: raw, class: ops }
`

// syncBuffer is a log sink the server's goroutines and the test share.
type syncBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *syncBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *syncBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// writeSetup writes a secret, a policy and a configuration file, and returns
// the configuration's path.
func writeSetup(t *testing.T, policyDoc string) string {
	t.Helper()
	dir := t.TempDir()
	write := func(name, content string) string {
		path := filepath.Join(dir, name)
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return path
	}
	secretPath := write("secret", secret+"\n")
	policyPath := write("policy.yaml", policyDoc)
	return write("logbook.yaml", "server:\n  host: 127.0.0.1\n  port: 1\nwebhook:\n  secret_file: "+secretPath+"\npolicy:\n  file: "+policyPath+"\n")
}

func TestRun_RefusesToStart(t *testing.T) {
	tests := []struct {
		name   string
		policy string
		want   string
	}{
		{name: "unknown policy key", policy: strings.Replace(goodPolicy, "enforced:", "enforce:", 1), want: "field enforce not found"},
		{name: "when", policy: strings.Replace(goodPolicy, "    match:", "    when: 'runner.group == \"x\"'\n    match:", 1), want: "when is not supported"},
		{name: "policy key it cannot evaluate", policy: strings.Replace(goodPolicy, "runner.class:", "repo.properties.scope:", 1), want: `match key \"repo.properties.scope\" cannot be evaluated`},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			code := run(t.Context(), []string{"-config", writeSetup(t, tt.policy)}, &stdout, &stderr)
			if code != 1 {
				t.Fatalf("got exit code %d, want 1", code)
			}
			if !strings.Contains(stdout.String(), "startup refused") || !strings.Contains(stdout.String(), tt.want) {
				t.Fatalf("got log %s, want it to name %q", stdout.String(), tt.want)
			}
		})
	}
}

func TestRun_ConfigurationRefused(t *testing.T) {
	var stdout, stderr bytes.Buffer
	path := filepath.Join(t.TempDir(), "logbook.yaml")
	if err := os.WriteFile(path, []byte("policy:\n  file: /p.yaml\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := run(t.Context(), []string{"-config", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("got exit code %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "webhook.secret_file is required") {
		t.Fatalf("got %s, want the missing setting named", stdout.String())
	}
}

func TestRun_BadFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("got exit code %d, want 2", code)
	}
}

func TestServe_SignedDeliveryThenStop(t *testing.T) {
	cfg, err := config.Load(writeSetup(t, goodPolicy))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	logs := &syncBuffer{}
	svc, err := build(cfg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- svc.serve(ctx, ln, time.Second) }()

	body, err := os.ReadFile(filepath.Join("..", "..", "internal", "runner", "testdata", "hosted.json"))
	if err != nil {
		t.Fatal(err)
	}
	client := &http.Client{Timeout: 5 * time.Second}
	post := func(signature string) *http.Response {
		t.Helper()
		req, err := http.NewRequestWithContext(t.Context(), http.MethodPost, "http://"+ln.Addr().String()+"/webhook", bytes.NewReader(body))
		if err != nil {
			t.Fatal(err)
		}
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", "workflow_job")
		req.Header.Set("X-GitHub-Delivery", "0b5c7f50-cc78-11e3-81ab-4c9367dc0958")
		if signature != "" {
			req.Header.Set("X-Hub-Signature-256", signature)
		}
		resp, err := client.Do(req)
		if err != nil {
			t.Fatalf("POST /webhook: %v", err)
		}
		t.Cleanup(func() { _ = resp.Body.Close() })
		return resp
	}

	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write(body)
	if resp := post("sha256=" + hex.EncodeToString(mac.Sum(nil))); resp.StatusCode != http.StatusAccepted {
		t.Fatalf("signed: got %d, want 202", resp.StatusCode)
	}
	resp := post("")
	if resp.StatusCode != http.StatusUnauthorized {
		t.Fatalf("unsigned: got %d, want 401", resp.StatusCode)
	}
	var refusal map[string]string
	if err := json.NewDecoder(io.LimitReader(resp.Body, 1<<10)).Decode(&refusal); err != nil || refusal["code"] != "invalid_signature" {
		t.Fatalf("unsigned: got %v %v, want code invalid_signature", refusal, err)
	}
	if svc.queue.Len() != 1 {
		t.Fatalf("got %d jobs queued, want 1", svc.queue.Len())
	}

	cancel()
	if err := <-served; err != nil {
		t.Fatalf("serve: %v", err)
	}
	out := logs.String()
	for _, want := range []string{`"msg":"capture decided"`, `"job_id":30001`, `"runner_class":"github-hosted"`, `"rules":["hosted-raw"]`, `"mode":"raw"`, `"class":"ops"`, `"policy_sha256":"`, `"msg":"queued jobs dropped at stop","jobs":1`, `"msg":"logbook stopped"`} {
		if !strings.Contains(out, want) {
			t.Errorf("logs lack %s:\n%s", want, out)
		}
	}
}
