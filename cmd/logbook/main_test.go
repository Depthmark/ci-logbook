package main

import (
	"bytes"
	"compress/gzip"
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/depthmark/ci-logbook/internal/config"
	"github.com/depthmark/ci-logbook/internal/telemetry/telemetrytest"
	"github.com/depthmark/ci-logbook/internal/token"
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

// writeSetup writes a secret, a policy, a storage folder and a configuration
// file with a github-sts token source, and returns the configuration's path.
func writeSetup(t *testing.T, policyDoc string) string {
	t.Helper()
	return writeSetupWithToken(t, policyDoc, "token:\n  source: sts\n  sts:\n    url: https://sts.example.com\n    identity: capture\n    token_dir: /var/run/secrets/tokens\n")
}

// writeSetupWithToken is writeSetup with the token section given.
func writeSetupWithToken(t *testing.T, policyDoc, tokenSection string) string {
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
	storage := filepath.Join(dir, "storage")
	if err := os.Mkdir(storage, 0o700); err != nil {
		t.Fatal(err)
	}
	return write("logbook.yaml", "server:\n  host: 127.0.0.1\n  port: 1\nwebhook:\n  secret_file: "+secretPath+"\npolicy:\n  file: "+policyPath+"\nstorage:\n  fs:\n    dir: "+storage+"\n"+tokenSection)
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

func TestRun_StorageRefusesToStart(t *testing.T) {
	path := writeSetup(t, goodPolicy)
	if err := os.Remove(filepath.Join(filepath.Dir(path), "storage")); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-config", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("got exit code %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "storage.fs.dir: opening the storage folder") {
		t.Fatalf("got %s, want the setting named", stdout.String())
	}
}

func TestRun_ScanFolderRefusesToStart(t *testing.T) {
	path := writeSetup(t, goodPolicy)
	dir := filepath.Dir(path)
	content, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	scanSection := "scan:\n  spool_dir: " + dir + "\n  scanners:\n    - name: fake\n      version: \"1\"\n      image: example.com/fake@sha256:" + strings.Repeat("0", 64) + "\n      results_dir: " + dir + "/none\n"
	if err := os.WriteFile(path, append(content, scanSection...), 0o600); err != nil {
		t.Fatal(err)
	}
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-config", path}, &stdout, &stderr); code != 1 {
		t.Fatalf("got exit code %d, want 1", code)
	}
	if !strings.Contains(stdout.String(), "scan.scanners[0].results_dir: ") {
		t.Fatalf("got %s, want the setting named", stdout.String())
	}
}

func TestRun_BadFlag(t *testing.T) {
	var stdout, stderr bytes.Buffer
	if code := run(t.Context(), []string{"-nope"}, &stdout, &stderr); code != 2 {
		t.Fatalf("got exit code %d, want 2", code)
	}
}

// fakeGitHub gives logbook's App a token, and answers 404 when it asks for a
// job's run. The channel receives each such call's Authorization.
func fakeGitHub(t *testing.T) (apiURL string, asked <-chan string) {
	t.Helper()
	calls := make(chan string, 1)
	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"ghs_test","expires_at":"2099-01-01T00:00:00Z","permissions":{"actions":"read","metadata":"read"},"repository_selection":"all"}`)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/actions/runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		calls <- r.Header.Get("Authorization")
		w.WriteHeader(http.StatusNotFound)
	})
	srv := httptest.NewServer(mux)
	t.Cleanup(srv.Close)
	return srv.URL, calls
}

func TestServe_SignedDeliveryThenStop(t *testing.T) {
	apiURL, asked := fakeGitHub(t)
	traces := &syncBuffer{}
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(traces, r.Body) }))
	defer collector.Close()
	cfg, err := config.Load(writeSetupWithToken(t, goodPolicy, "tracing:\n  endpoint: "+collector.URL+"\ngithub:\n  api_url: "+apiURL+"\ntoken:\n  source: app\n  app:\n    id: 12345\n    private_key_file: "+writePEM(t)+"\n"))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	logs := &syncBuffer{}
	svc, err := build(t.Context(), cfg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	metricsLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(t.Context())
	defer cancel()
	served := make(chan error, 1)
	go func() { served <- svc.serve(ctx, ln, metricsLn, time.Second) }()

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
	if got := <-asked; got != "Bearer ghs_test" {
		t.Fatalf("GitHub was asked for the run with %q, want the installation's token", got)
	}

	for addr, want := range map[string]int{metricsLn.Addr().String(): http.StatusOK, ln.Addr().String(): http.StatusNotFound} {
		resp, err := client.Get("http://" + addr + "/metrics")
		if err != nil {
			t.Fatalf("GET /metrics: %v", err)
		}
		_ = resp.Body.Close()
		if resp.StatusCode != want {
			t.Errorf("GET /metrics on %s: got %d, want %d: the metrics have a port of their own", addr, resp.StatusCode, want)
		}
	}

	cancel()
	if err := <-served; err != nil {
		t.Fatalf("serve: %v", err)
	}
	if !strings.Contains(traces.String(), "stopped") {
		t.Error("the trace of the job lost at the stop was not sent")
	}
	out := logs.String()
	for _, want := range []string{`"msg":"capture decided"`, `"job_id":30001`, `"runner_class":"github-hosted"`, `"rules":["hosted-raw"]`, `"mode":"raw"`, `"class":"ops"`, `"policy_sha256":"`, `"msg":"log not stored"`, `"code":"stopped"`, `"msg":"logbook stopped"`} {
		if !strings.Contains(out, want) {
			t.Errorf("logs lack %s:\n%s", want, out)
		}
	}
}

// TestService_OneTraceIDFromDeliveryToAlert follows deliveries through the whole
// service: one job is captured, scanned and alerted on, two are still queued
// when it stops.
func TestService_OneTraceIDFromDeliveryToAlert(t *testing.T) {
	const leaked = "ghp_a_token_in_the_log"
	body, err := os.ReadFile(filepath.Join("..", "..", "internal", "runner", "testdata", "hosted.json"))
	if err != nil {
		t.Fatal(err)
	}
	var payload struct {
		Job struct {
			ID      int64 `json:"id"`
			RunID   int64 `json:"run_id"`
			Attempt int64 `json:"run_attempt"`
		} `json:"workflow_job"`
		Repository struct {
			ID    int64 `json:"id"`
			Owner struct {
				ID int64 `json:"id"`
			} `json:"owner"`
		} `json:"repository"`
	}
	if err := json.Unmarshal(body, &payload); err != nil {
		t.Fatal(err)
	}

	mux := http.NewServeMux()
	mux.HandleFunc("POST /app/installations/{id}/access_tokens", func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusCreated)
		_, _ = io.WriteString(w, `{"token":"ghs_test","expires_at":"2099-01-01T00:00:00Z","permissions":{"actions":"read"},"repository_selection":"all"}`)
	})
	mux.HandleFunc("GET /repos/{owner}/{repo}/actions/runs/{id}", func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, `{"id":`+r.PathValue("id")+`,"created_at":"2026-12-25T00:00:00Z"}`)
	})
	github := httptest.NewServer(mux)
	defer github.Close()

	traces := &syncBuffer{}
	collector := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) { _, _ = io.Copy(traces, r.Body) }))
	defer collector.Close()

	spool, results := t.TempDir(), t.TempDir()
	path := writeSetupWithToken(t, goodPolicy, "github:\n  api_url: "+github.URL+"\ntoken:\n  source: app\n  app:\n    id: 12345\n    private_key_file: "+writePEM(t)+
		"\ntracing:\n  endpoint: "+collector.URL+"\nscan:\n  spool_dir: "+spool+"\n  scanners:\n    - {name: fake, version: \"1\", image: \"example.com/fake@sha256:"+strings.Repeat("0", 64)+"\", results_dir: "+results+"}\n")
	// The log is stored already, since GitHub's answer to a download is https.
	object := filepath.Join(filepath.Dir(path), "storage", fmt.Sprintf("ops/v1/127.0.0.1/%d/%d/2026/12/run-%d.%d/job-%d/log.raw.gz",
		payload.Repository.Owner.ID, payload.Repository.ID, payload.Job.RunID, payload.Job.Attempt, payload.Job.ID))
	if err := os.MkdirAll(filepath.Dir(object), 0o700); err != nil {
		t.Fatal(err)
	}
	var log bytes.Buffer
	zip := gzip.NewWriter(&log)
	_, _ = io.WriteString(zip, "TOKEN="+leaked+"\n")
	_ = zip.Close()
	if err := os.WriteFile(object, log.Bytes(), 0o600); err != nil {
		t.Fatal(err)
	}

	cfg, err := config.Load(path)
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	logs := &syncBuffer{}
	svc, err := build(t.Context(), cfg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	deliver := func(id string) string {
		t.Helper()
		mac := hmac.New(sha256.New, []byte(secret))
		mac.Write(body)
		req := httptest.NewRequest(http.MethodPost, "/webhook", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		req.Header.Set("X-GitHub-Event", "workflow_job")
		req.Header.Set("X-GitHub-Delivery", id)
		req.Header.Set("X-Hub-Signature-256", "sha256="+hex.EncodeToString(mac.Sum(nil)))
		rec := httptest.NewRecorder()
		svc.handler.ServeHTTP(rec, req)
		var answer map[string]string
		if err := json.Unmarshal(rec.Body.Bytes(), &answer); err != nil || rec.Code != http.StatusAccepted {
			t.Fatalf("got %d %s, want 202", rec.Code, rec.Body)
		}
		return answer["trace_id"]
	}

	ctx, stop := context.WithCancel(t.Context())
	defer stop()
	ran := make(chan struct{})
	// Delivered before the worker runs, which could log ahead of the webhook.
	traceOf := map[string]string{"captured": deliver("captured")}
	go func() { defer close(ran); svc.worker.Run(ctx) }()
	var spooled []string
	for deadline := time.Now().Add(20 * time.Second); !strings.Contains(logs.String(), `"msg":"job finished"`); time.Sleep(10 * time.Millisecond) {
		if time.Now().After(deadline) {
			t.Fatalf("the job never finished:\n%s", logs)
		}
		if len(spooled) > 0 {
			continue // A second answer could be swept while it is written.
		}
		spooled, _ = filepath.Glob(filepath.Join(spool, "*.log"))
		for _, p := range spooled { // the scanner
			answer := `{"version":"2.1.0","runs":[{"results":[{"ruleId":"github-pat","message":{"text":"` + leaked + `"},"locations":[{"physicalLocation":{"region":{"startLine":1}}}]}]}]}`
			name := filepath.Join(results, strings.TrimSuffix(filepath.Base(p), ".log"))
			if err := errors.Join(os.WriteFile(name+".tmp", []byte(answer), 0o600), os.Rename(name+".tmp", name+".sarif")); err != nil {
				t.Fatal(err)
			}
		}
	}
	stop()
	<-ran
	traceOf["lost-1"], traceOf["lost-2"] = deliver("lost-1"), deliver("lost-2")
	svc.drop()
	if err := svc.tracer.Shutdown(t.Context()); err != nil {
		t.Errorf("Shutdown: %v", err)
	}

	for delivery, traceID := range traceOf {
		if id, err := hex.DecodeString(traceID); err != nil || !strings.Contains(traces.String(), string(id)) {
			t.Errorf("the collector has no trace %s of delivery %s", traceID, delivery)
		}
	}
	if strings.Contains(traces.String(), leaked) || strings.Contains(traces.String(), "ghs_test") {
		t.Error("the traces hold a secret")
	}
	if !strings.Contains(traces.String(), "github token") {
		t.Error("no span says that the job waited for a token")
	}
	telemetrytest.CheckLines(t, logs.String())
	if strings.Contains(logs.String(), leaked) || strings.Contains(logs.String(), "ghs_test") {
		t.Errorf("the log lines hold a secret:\n%s", logs)
	}
	said, ended := map[string][]string{}, map[string]any{}
	for text := range strings.Lines(logs.String()) {
		var line map[string]any
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Fatal(err)
		}
		id, _ := line["delivery_id"].(string)
		if id == "" {
			continue
		}
		if line["trace_id"] != traceOf[id] {
			t.Errorf("delivery %s was answered trace_id %s, but its line says %s", id, traceOf[id], text)
		}
		said[id] = append(said[id], line["msg"].(string))
		if line["msg"] == "job finished" {
			ended[id] = line["result"]
		}
	}
	if want := []string{"capture decided", "log already stored", "log scanned", "secret found in a job log", "job finished"}; !slices.Equal(said["captured"], want) {
		t.Errorf("got lines %q, want %q", said["captured"], want)
	}
	for _, id := range []string{"lost-1", "lost-2"} {
		if want := []string{"capture decided", "job finished"}; !slices.Equal(said[id], want) || ended[id] != "stopped" {
			t.Errorf("%s: got lines %q and result %v, want %q and stopped", id, said[id], ended[id], want)
		}
	}
	if !strings.Contains(logs.String(), `"msg":"queued jobs dropped at stop","jobs":2`) {
		t.Errorf("the stop does not count the lost jobs:\n%s", logs)
	}
}

func writePEM(t *testing.T) string {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(t.TempDir(), "app.pem")
	data := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return path
}

func TestBuild_AppSourceWithPEM(t *testing.T) {
	section := "token:\n  source: app\n  app:\n    id: 12345\n    private_key_file: " + writePEM(t) + "\n"
	cfg, err := config.Load(writeSetupWithToken(t, goodPolicy, section))
	if err != nil {
		t.Fatalf("config.Load: %v", err)
	}
	logs := &syncBuffer{}
	svc, err := build(t.Context(), cfg, slog.New(slog.NewJSONHandler(logs, nil)))
	if err != nil {
		t.Fatalf("build: %v", err)
	}
	if _, ok := svc.tokens.logs.(*token.AppSource); !ok {
		t.Fatalf("got %T, want *token.AppSource", svc.tokens.logs)
	}
	if svc.tokens.checks != nil {
		t.Fatalf("got %T that writes check runs, want none unless the operator turns them on", svc.tokens.checks)
	}
	cfg.Alert.CheckRun.Enabled = true
	if svc, err = build(t.Context(), cfg, slog.New(slog.NewJSONHandler(logs, nil))); err != nil || svc.tokens.checks == nil || svc.tokens.checks == svc.tokens.logs {
		t.Fatalf("with check runs on: got %+v, %v, want a source of their own", svc, err)
	}
	if !strings.Contains(logs.String(), `"msg":"token source ready","source":"app","issuer":"app_id=12345"`) {
		t.Fatalf("got logs %s", logs.String())
	}
}

func TestRun_TokenSourceRefusesToStart(t *testing.T) {
	garbage := filepath.Join(t.TempDir(), "garbage.pem")
	if err := os.WriteFile(garbage, []byte("-----BEGIN RSA PRIVATE KEY-----\nbm90IGEga2V5\n-----END RSA PRIVATE KEY-----\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	vault := "    key_vault:\n      key_id: https://v.vault.azure.net/keys/app\n      client_id: %s\n      tenant_id: 00000000-0000-0000-0000-000000000002\n      token_file: /var/run/secrets/azure/token\n"
	tests := []struct {
		name    string
		section string
		want    string
	}{
		{name: "neither key", section: "token:\n  source: app\n  app:\n    id: 1\n", want: "token.app.private_key_file or token.app.key_vault.key_id is required"},
		{name: "both keys", section: "token:\n  source: app\n  app:\n    id: 1\n    private_key_file: /k\n" + fmt.Sprintf(vault, "00000000-0000-0000-0000-000000000001"), want: "not both"},
		{name: "unreadable PEM", section: "token:\n  source: app\n  app:\n    id: 1\n    private_key_file: /nonexistent/app.pem\n", want: "token.app.private_key_file: open /nonexistent/app.pem"},
		{name: "refused PEM", section: "token:\n  source: app\n  app:\n    id: 1\n    private_key_file: " + garbage + "\n", want: "invalid GitHub App private key"},
		{name: "Key Vault configuration refused", section: "token:\n  source: app\n  app:\n    id: 1\n" + fmt.Sprintf(vault, "not-a-guid"), want: "token.app.key_vault: invalid Azure Key Vault signer configuration"},
		{name: "github-sts over plain http", section: "token:\n  source: sts\n  sts:\n    url: http://sts.example.com\n    identity: capture\n    token_dir: /t\n", want: "token.sts: invalid token source configuration: url"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var stdout, stderr bytes.Buffer
			if code := run(t.Context(), []string{"-config", writeSetupWithToken(t, goodPolicy, tt.section)}, &stdout, &stderr); code != 1 {
				t.Fatalf("got exit code %d, want 1", code)
			}
			if !strings.Contains(stdout.String(), tt.want) {
				t.Fatalf("got log %s, want it to name %q", stdout.String(), tt.want)
			}
		})
	}
}
