package yamlstrict

import (
	"errors"
	"strings"
	"testing"
)

type testConfig struct {
	Nested struct {
		Enabled bool `yaml:"enabled"`
	} `yaml:"nested"`
	Labels map[string]string `yaml:"labels"`
}

func TestDecode_OneKnownDocument(t *testing.T) {
	var cfg testConfig
	if err := Decode([]byte("nested:\n  enabled: true\n"), &cfg); err != nil {
		t.Fatalf("Decode: %v", err)
	}
	if !cfg.Nested.Enabled {
		t.Fatal("got enabled false, want true")
	}
}

func TestDecode_Rejected(t *testing.T) {
	tests := []struct {
		name    string
		content string
		wantErr error
		want    string
	}{
		{name: "unknown top-level field", content: "typo: true\n", want: "field typo not found"},
		{name: "unknown nested field", content: "nested:\n  typo: true\n", want: "field typo not found"},
		{name: "duplicate struct key", content: "nested:\n  enabled: true\n  enabled: false\n", want: "already defined"},
		{name: "duplicate map key", content: "labels:\n  a: x\n  a: y\n", want: "already defined"},
		{name: "second document", content: "nested: {}\n---\nnested: {}\n", wantErr: ErrMultipleDocuments},
		{name: "empty file", content: "", wantErr: ErrEmpty},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			var cfg testConfig
			err := Decode([]byte(tt.content), &cfg)
			if err == nil {
				t.Fatal("got no error, want one")
			}
			if tt.wantErr != nil && !errors.Is(err, tt.wantErr) {
				t.Fatalf("got %v, want %v", err, tt.wantErr)
			}
			if tt.want != "" && !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %q, want it to contain %q", err, tt.want)
			}
		})
	}
}
