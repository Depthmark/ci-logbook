package config

import (
	"errors"
	"strings"
	"testing"
)

// base has no storage; withStorage does.
const (
	base        = "webhook:\n  secret_file: /s\npolicy:\n  file: /p.yaml\n"
	withStorage = base + "storage:\n  fs:\n    dir: /var/lib/ci-logbook\n"
)

func TestLoad_TokenSources(t *testing.T) {
	tests := []struct {
		name string
		file string
		env  map[string]string
		want func(*Settings) bool
	}{
		{
			name: "App with a PEM",
			file: withStorage + "token:\n  source: app\n  app:\n    id: 12345\n    private_key_file: /run/secrets/app.pem\n",
			want: func(s *Settings) bool {
				return s.Token.App.ID == 12345 && s.Token.App.PrivateKeyFile == "/run/secrets/app.pem"
			},
		},
		{
			name: "App by client ID with a Key Vault key and the webhook's token file",
			file: withStorage + "token:\n  source: app\n  app:\n    client_id: Iv23liExample\n    key_vault:\n      key_id: https://v.vault.azure.net/keys/app\n      client_id: 00000000-0000-0000-0000-000000000001\n      tenant_id: 00000000-0000-0000-0000-000000000002\n",
			env:  map[string]string{"AZURE_FEDERATED_TOKEN_FILE": "/var/run/secrets/azure/tokens/azure-identity-token"},
			want: func(s *Settings) bool {
				return s.Token.App.KeyVault.TokenFile == "/var/run/secrets/azure/tokens/azure-identity-token"
			},
		},
		{
			name: "github-sts",
			file: withStorage + "github:\n  api_url: https://ghes.example.com/api/v3\ntoken:\n  source: sts\n  sts:\n    url: https://sts.example.com\n    identity: capture\n    app: logbook\n    token_file: /t\n",
			want: func(s *Settings) bool {
				return s.Token.STS.App == "logbook" && s.GitHub.APIURL == "https://ghes.example.com/api/v3"
			},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			for k, v := range tt.env {
				t.Setenv(k, v)
			}
			cfg, err := Load(writeFile(t, "logbook.yaml", tt.file))
			if err != nil {
				t.Fatalf("Load: %v", err)
			}
			if !tt.want(cfg) {
				t.Fatalf("got %+v", cfg.Token)
			}
		})
	}
}

func TestLoad_TokenRejected(t *testing.T) {
	tests := []struct {
		name string
		file string
		want string
	}{
		{name: "no source", file: withStorage, want: `token.source must be "app" or "sts" (got "")`},
		{name: "unknown source", file: withStorage + "token:\n  source: pat\n", want: `(got "pat")`},
		{name: "App without an ID", file: withStorage + "token:\n  source: app\n  app:\n    private_key_file: /k\n", want: "token.app.id or token.app.client_id is required"},
		{name: "App with both IDs", file: withStorage + "token:\n  source: app\n  app:\n    id: 1\n    client_id: Iv1\n    private_key_file: /k\n", want: "not both"},
		{name: "App with neither key", file: withStorage + "token:\n  source: app\n  app:\n    id: 1\n", want: "token.app.private_key_file or token.app.key_vault.key_id is required"},
		{name: "App with both keys", file: withStorage + "token:\n  source: app\n  app:\n    id: 1\n    private_key_file: /k\n    key_vault:\n      key_id: https://v.vault.azure.net/keys/app\n", want: "set token.app.private_key_file or token.app.key_vault.key_id, not both"},
		{name: "App with a negative ID", file: withStorage + "token:\n  source: app\n  app:\n    id: -1\n    private_key_file: /k\n", want: "token.app.id must be positive"},
		{name: "unknown App key", file: withStorage + "token:\n  source: app\n  app:\n    id: 1\n    pem: /k\n", want: "field pem not found"},
		{name: "github-sts without a URL", file: withStorage + "token:\n  source: sts\n  sts:\n    identity: c\n    token_file: /t\n", want: "token.sts.url is required"},
		{name: "github-sts without an identity", file: withStorage + "token:\n  source: sts\n  sts:\n    url: https://s\n    token_file: /t\n", want: "token.sts.identity is required"},
		{name: "github-sts without a token file", file: withStorage + "token:\n  source: sts\n  sts:\n    url: https://s\n    identity: c\n", want: "token.sts.token_file is required"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Load(writeFile(t, "logbook.yaml", tt.file))
			if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %v, want ErrInvalid naming %q", err, tt.want)
			}
		})
	}
}

func TestLoad_TokenAppIDFromEnvironment(t *testing.T) {
	t.Setenv("LOGBOOK_TOKEN_APP_ID", "twelve")
	_, err := Load(writeFile(t, "logbook.yaml", withStorage+"token:\n  source: app\n  app:\n    private_key_file: /k\n"))
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "LOGBOOK_TOKEN_APP_ID must be a whole number") {
		t.Fatalf("got %v", err)
	}
}
