package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// classes is what a runner classifier with arc and larger mappings returns.
var classes = []string{"arc", "github-hosted", "larger", "none", "self-hosted", "unknown"}

func mustParse(t *testing.T, doc string) *Policy {
	t.Helper()
	p, err := Parse([]byte(doc), classes)
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	return p
}

func TestDecide_Precedence(t *testing.T) {
	p := mustParse(t, `apiVersion: logbook/v1
kind: CapturePolicy
rules:
  - name: squad-opt-in
    match:
      runner.labels: [squad-*]
    capture: { mode: raw, class: team }
  - name: sandboxes
    match:
      runner.labels: [sandbox-*]
    action: exclude
  - name: production-runners
    enforced: true
    match:
      runner.labels: [prod-*]
    capture: { mode: raw, class: ops }
  - name: production-metadata
    enforced: true
    match:
      runner.labels: [prod-meta]
    capture: { mode: metadata }
  - name: arc-sox
    enforced: true
    match:
      runner.class: arc
    capture: { mode: raw, class: sox-evidence }
  - name: default
    capture: { mode: metadata }
`)
	tests := []struct {
		name      string
		in        Input
		wantMode  Mode
		wantClass string
		wantRule  string
		wantRules []string
	}{
		{
			name:     "enforced beats an exclude that comes first",
			in:       Input{RunnerClass: "self-hosted", Labels: []string{"sandbox-1", "prod-eu"}},
			wantMode: ModeRaw, wantClass: "ops", wantRule: "production-runners",
			wantRules: []string{"sandboxes", "production-runners", "default"},
		},
		{
			name:     "exclude beats an opt-in capture",
			in:       Input{RunnerClass: "self-hosted", Labels: []string{"squad-a", "sandbox-1"}},
			wantMode: ModeMetadata, wantRule: "sandboxes",
			wantRules: []string{"squad-opt-in", "sandboxes", "default"},
		},
		{
			name:     "raw beats metadata among captures",
			in:       Input{RunnerClass: "self-hosted", Labels: []string{"squad-a"}},
			wantMode: ModeRaw, wantClass: "team", wantRule: "squad-opt-in",
			wantRules: []string{"squad-opt-in", "default"},
		},
		{
			name:     "enforced raw beats enforced metadata that comes first",
			in:       Input{RunnerClass: "self-hosted", Labels: []string{"prod-meta"}},
			wantMode: ModeRaw, wantClass: "ops", wantRule: "production-runners",
			wantRules: []string{"production-runners", "production-metadata", "default"},
		},
		{
			name:     "file order breaks a tie between enforced raw rules",
			in:       Input{RunnerClass: "arc", Labels: []string{"prod-eu"}},
			wantMode: ModeRaw, wantClass: "ops", wantRule: "production-runners",
			wantRules: []string{"production-runners", "arc-sox", "default"},
		},
		{
			name:     "a rule without match keys matches every job",
			in:       Input{RunnerClass: "github-hosted", Labels: []string{"ubuntu-latest"}},
			wantMode: ModeMetadata, wantRule: "default",
			wantRules: []string{"default"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			d := p.Decide(tt.in)
			if d.Mode != tt.wantMode || d.Class != tt.wantClass || d.Rule != tt.wantRule {
				t.Fatalf("got mode %q class %q rule %q, want %q %q %q", d.Mode, d.Class, d.Rule, tt.wantMode, tt.wantClass, tt.wantRule)
			}
			if !slices.Equal(d.Rules, tt.wantRules) {
				t.Fatalf("got rules %v, want %v", d.Rules, tt.wantRules)
			}
			if d.PolicySHA256 != p.SHA256() {
				t.Fatalf("got policy %q, want %q", d.PolicySHA256, p.SHA256())
			}
		})
	}
}

func TestDecide_KeysANDValuesOR(t *testing.T) {
	p := mustParse(t, `apiVersion: logbook/v1
kind: CapturePolicy
rules:
  - name: arc-or-larger-on-linux
    match:
      runner.class: [arc, larger]
      runner.labels: [linux, "*-linux"]
    capture: { mode: raw, class: ops }
`)
	tests := []struct {
		name string
		in   Input
		want bool
	}{
		{name: "first class, first label", in: Input{RunnerClass: "arc", Labels: []string{"linux"}}, want: true},
		{name: "second class, second label", in: Input{RunnerClass: "larger", Labels: []string{"x", "ubuntu-linux"}}, want: true},
		{name: "class matches, no label does", in: Input{RunnerClass: "arc", Labels: []string{"windows"}}, want: false},
		{name: "label matches, class does not", in: Input{RunnerClass: "self-hosted", Labels: []string{"linux"}}, want: false},
		{name: "no labels", in: Input{RunnerClass: "arc"}, want: false},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := p.Decide(tt.in).Mode == ModeRaw
			if got != tt.want {
				t.Fatalf("got match %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecide_LabelsMatchWholeAndCaseInsensitively(t *testing.T) {
	p := mustParse(t, `apiVersion: logbook/v1
kind: CapturePolicy
rules:
  - name: arc
    match:
      runner.labels: arc-*
    capture: { mode: raw, class: ops }
`)
	tests := []struct {
		label string
		want  bool
	}{
		{label: "ARC-large", want: true},
		{label: "arc-small", want: true},
		{label: "x-arc-large", want: false},
		{label: "arc", want: false},
	}
	for _, tt := range tests {
		t.Run(tt.label, func(t *testing.T) {
			d := p.Decide(Input{RunnerClass: "self-hosted", Labels: []string{tt.label}})
			if got := d.Mode == ModeRaw; got != tt.want {
				t.Fatalf("got match %v, want %v", got, tt.want)
			}
		})
	}
}

func TestDecide_NoMatchKeepsMetadata(t *testing.T) {
	p := mustParse(t, `apiVersion: logbook/v1
kind: CapturePolicy
rules:
  - name: arc
    match: { runner.class: arc }
    capture: { mode: raw, class: ops }
`)
	d := p.Decide(Input{RunnerClass: "github-hosted"})
	if d.Mode != ModeMetadata || d.Rule != "" || len(d.Rules) != 0 || d.Rules == nil {
		t.Fatalf("got %+v, want metadata, no rule and an empty rule list", d)
	}
}

func TestParse_SHA256OfFileBytes(t *testing.T) {
	doc := "apiVersion: logbook/v1\nkind: CapturePolicy\nrules:\n  - name: default\n    capture: { mode: metadata }\n"
	sum := sha256.Sum256([]byte(doc))
	if got, want := mustParse(t, doc).SHA256(), hex.EncodeToString(sum[:]); got != want {
		t.Fatalf("got %s, want %s", got, want)
	}
}

func TestParse_Rejected(t *testing.T) {
	const header = "apiVersion: logbook/v1\nkind: CapturePolicy\nrules:\n"
	tests := []struct {
		name string
		doc  string
		want string
	}{
		{name: "unknown top-level key", doc: header + "  - name: a\n    capture: { mode: metadata }\nrevision: 2\n", want: "field revision not found"},
		{name: "unknown rule key", doc: header + "  - name: a\n    enforce: true\n    capture: { mode: metadata }\n", want: "field enforce not found"},
		{name: "unknown capture key", doc: header + "  - name: a\n    capture: { mode: raw, class: ops, retention: 7y }\n", want: "field retention not found"},
		{name: "match key it cannot evaluate", doc: header + "  - name: a\n    match: { repo.properties.compliance-scope: [sox] }\n    capture: { mode: metadata }\n", want: `match key "repo.properties.compliance-scope" cannot be evaluated`},
		{name: "when", doc: header + "  - name: production\n    when: 'runner.group == \"production\"'\n    capture: { mode: raw, class: ops }\n", want: `rule "production": when is not supported`},
		{name: "empty when", doc: header + "  - name: a\n    when: ''\n    capture: { mode: metadata }\n", want: "when is not supported"},
		{name: "null when", doc: header + "  - name: a\n    when: ~\n    capture: { mode: metadata }\n", want: "when is not supported"},
		{name: "mode raw+structured", doc: header + "  - name: a\n    capture: { mode: raw+structured, class: ops }\n", want: `capture.mode must be "raw" or "metadata" (got "raw+structured")`},
		{name: "mode missing", doc: header + "  - name: a\n    capture: { class: ops }\n", want: `capture.mode must be "raw" or "metadata" (got "")`},
		{name: "duplicate rule name", doc: header + "  - name: a\n    capture: { mode: metadata }\n  - name: a\n    action: exclude\n", want: `rules[1]: name "a" is already used by rules[0]`},
		{name: "duplicate key", doc: header + "  - name: a\n    name: b\n    capture: { mode: metadata }\n", want: "already defined"},
		{name: "duplicate match key", doc: header + "  - name: a\n    match:\n      runner.class: arc\n      runner.class: larger\n    capture: { mode: metadata }\n", want: "already defined"},
		{name: "second document", doc: header + "  - name: a\n    capture: { mode: metadata }\n---\napiVersion: logbook/v1\n", want: "only one YAML document"},
		{name: "empty file", doc: "", want: "a YAML document is required"},
		{name: "other apiVersion", doc: "apiVersion: archiver/v1\nkind: CapturePolicy\nrules:\n  - name: a\n    capture: { mode: metadata }\n", want: `apiVersion must be "logbook/v1" (got "archiver/v1")`},
		{name: "other kind", doc: "apiVersion: logbook/v1\nkind: Policy\nrules:\n  - name: a\n    capture: { mode: metadata }\n", want: `kind must be "CapturePolicy"`},
		{name: "no rules", doc: "apiVersion: logbook/v1\nkind: CapturePolicy\nrules: []\n", want: "at least one rule"},
		{name: "rule name with a space", doc: header + "  - name: my rule\n    capture: { mode: metadata }\n", want: `got "my rule"`},
		{name: "missing rule name", doc: header + "  - capture: { mode: metadata }\n", want: `got ""`},
		{name: "neither capture nor action", doc: header + "  - name: a\n    match: { runner.class: arc }\n", want: "set capture or action: exclude"},
		{name: "both capture and action", doc: header + "  - name: a\n    action: exclude\n    capture: { mode: metadata }\n", want: "not both"},
		{name: "other action", doc: header + "  - name: a\n    action: skip\n", want: `action must be "exclude" (got "skip")`},
		{name: "enforced exclude", doc: header + "  - name: a\n    enforced: true\n    action: exclude\n", want: "an enforced rule cannot exclude"},
		{name: "raw without class", doc: header + "  - name: a\n    capture: { mode: raw }\n", want: "capture.class must match"},
		{name: "metadata with class", doc: header + "  - name: a\n    capture: { mode: metadata, class: ops }\n", want: "capture.class must be empty"},
		{name: "runner class no mapping assigns", doc: header + "  - name: a\n    match: { runner.class: [arc-runner] }\n    capture: { mode: metadata }\n", want: `"arc-runner" is not a class this logbook assigns`},
		{name: "empty value list", doc: header + "  - name: a\n    match: { runner.labels: [] }\n    capture: { mode: metadata }\n", want: "must list 1 to 100 values (got 0)"},
		{name: "empty label pattern", doc: header + "  - name: a\n    match: { runner.labels: [''] }\n    capture: { mode: metadata }\n", want: "match.runner.labels[0]"},
		{name: "nested match value", doc: header + "  - name: a\n    match: { runner.labels: [[arc]] }\n    capture: { mode: metadata }\n", want: "must be a string"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := Parse([]byte(tt.doc), classes)
			if !errors.Is(err, ErrInvalid) {
				t.Fatalf("got %v, want ErrInvalid", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestParse_TooManyRules(t *testing.T) {
	var b strings.Builder
	b.WriteString("apiVersion: logbook/v1\nkind: CapturePolicy\nrules:\n")
	for i := range maxRules + 1 {
		b.WriteString("  - name: r" + strings.Repeat("x", i%50) + string(rune('a'+i%26)) + "\n    capture: { mode: metadata }\n")
	}
	_, err := Parse([]byte(b.String()), classes)
	if !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "at most 500 rules") {
		t.Fatalf("got %v, want the rule cap", err)
	}
}

func TestLoad_NamesTheFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "policy.yaml")
	if err := os.WriteFile(path, []byte("apiVersion: logbook/v1\nkind: CapturePolicy\nrules:\n  - name: a\n    typo: 1\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	_, err := Load(path, classes)
	if err == nil || !strings.Contains(err.Error(), path) || !strings.Contains(err.Error(), "field typo not found") {
		t.Fatalf("got %v, want the path and the key", err)
	}
	if _, err := Load(filepath.Join(dir, "missing.yaml"), classes); err == nil {
		t.Fatal("got no error for a missing file, want one")
	}
}

func TestLoad_TooLarge(t *testing.T) {
	path := filepath.Join(t.TempDir(), "policy.yaml")
	if err := os.WriteFile(path, []byte("# "+strings.Repeat("x", maxFileBytes)), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(path, classes); !errors.Is(err, ErrInvalid) || !strings.Contains(err.Error(), "over") {
		t.Fatalf("got %v, want the size cap", err)
	}
}
