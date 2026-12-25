package runner

import (
	"errors"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/google/go-github/v93/github"
)

// The fixtures in testdata follow the shape of octokit/webhooks
// payload-examples/api.github.com/workflow_job: one delivery per runner type.
// The jobs in hosted, arc and never-started were recorded from GitHub on
// 2026-12-25, with IDs, labels and names that identify the repository replaced.

// operatorMappings is how an operator would name larger, ARC and vendor
// runners, which GitHub reports like any self-hosted runner.
var operatorMappings = []Mapping{
	{Class: "larger", Groups: []string{"larger-runners"}},
	{Class: "arc", Groups: []string{"arc-*"}},
	{Class: "vendor", Labels: []string{"blacksmith-*", "namespace-profile-*"}},
}

func loadFixture(t *testing.T, name string) Job {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("reading fixture: %v", err)
	}
	event, err := github.ParseWebHook("workflow_job", data)
	if err != nil {
		t.Fatalf("parsing fixture %s: %v", name, err)
	}
	ev, ok := event.(*github.WorkflowJobEvent)
	if !ok || ev.WorkflowJob == nil {
		t.Fatalf("fixture %s is not a workflow_job delivery", name)
	}
	return FromWorkflowJob(ev.WorkflowJob)
}

func TestClassify_RecordedPayloads(t *testing.T) {
	tests := []struct {
		fixture        string
		want           string
		wantNoMappings string
	}{
		{fixture: "hosted.json", want: ClassHosted, wantNoMappings: ClassHosted},
		{fixture: "self-hosted.json", want: ClassSelfHosted, wantNoMappings: ClassSelfHosted},
		{fixture: "larger.json", want: "larger", wantNoMappings: ClassSelfHosted},
		{fixture: "arc.json", want: "arc", wantNoMappings: ClassSelfHosted},
		{fixture: "vendor.json", want: "vendor", wantNoMappings: ClassSelfHosted},
		{fixture: "never-started.json", want: ClassNone, wantNoMappings: ClassNone},
		{fixture: "no-group.json", want: ClassUnknown, wantNoMappings: ClassUnknown},
	}
	configured, err := NewClassifier(operatorMappings)
	if err != nil {
		t.Fatalf("NewClassifier: %v", err)
	}
	builtIn, err := NewClassifier(nil)
	if err != nil {
		t.Fatalf("NewClassifier(nil): %v", err)
	}
	for _, tt := range tests {
		t.Run(tt.fixture, func(t *testing.T) {
			job := loadFixture(t, tt.fixture)
			if got := configured.Classify(job); got != tt.want {
				t.Errorf("with mappings: got %q, want %q", got, tt.want)
			}
			if got := builtIn.Classify(job); got != tt.wantNoMappings {
				t.Errorf("built-in rules only: got %q, want %q", got, tt.wantNoMappings)
			}
		})
	}
}

func TestClassify_MappingKeysAndValues(t *testing.T) {
	c, err := NewClassifier([]Mapping{
		// Both keys set: the label and the group must both match.
		{Class: "gpu", Labels: []string{"gpu-*"}, Groups: []string{"accelerated"}},
		// One key, two values: either value matches.
		{Class: "arm", Labels: []string{"*-arm64", "graviton-*"}},
	})
	if err != nil {
		t.Fatalf("NewClassifier: %v", err)
	}
	tests := []struct {
		name string
		job  Job
		want string
	}{
		{name: "label and group match", job: Job{RunnerID: 1, Labels: []string{"gpu-a100"}, GroupName: "Accelerated"}, want: "gpu"},
		{name: "label matches, group does not", job: Job{RunnerID: 1, Labels: []string{"gpu-a100"}, GroupName: "Default"}, want: ClassSelfHosted},
		{name: "first value", job: Job{RunnerID: 1, Labels: []string{"linux-arm64"}, GroupName: "Default"}, want: "arm"},
		{name: "second value", job: Job{RunnerID: 1, Labels: []string{"self-hosted", "Graviton-3"}, GroupName: "Default"}, want: "arm"},
		{name: "first mapping wins", job: Job{RunnerID: 1, Labels: []string{"gpu-arm64"}, GroupName: "accelerated"}, want: "gpu"},
		{name: "no runner beats every mapping", job: Job{Labels: []string{"gpu-a100"}, GroupName: "accelerated"}, want: ClassNone},
		{name: "a runner name alone is a runner", job: Job{RunnerName: "x", GroupName: "Default"}, want: ClassSelfHosted},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got := c.Classify(tt.job); got != tt.want {
				t.Fatalf("got %q, want %q", got, tt.want)
			}
		})
	}
}

func TestNewClassifier_Rejected(t *testing.T) {
	tooMany := make([]Mapping, maxMappings+1)
	for i := range tooMany {
		tooMany[i] = Mapping{Class: "c", Labels: []string{"x"}}
	}
	tests := []struct {
		name     string
		mappings []Mapping
		want     string
	}{
		{name: "upper-case class", mappings: []Mapping{{Class: "Larger", Labels: []string{"x"}}}, want: `got "Larger"`},
		{name: "empty class", mappings: []Mapping{{Labels: []string{"x"}}}, want: `got ""`},
		{name: "built-in class", mappings: []Mapping{{Class: ClassHosted, Labels: []string{"x"}}}, want: "built-in"},
		{name: "no key", mappings: []Mapping{{Class: "larger"}}, want: "neither labels nor groups"},
		{name: "empty label list", mappings: []Mapping{{Class: "larger", Labels: []string{}}}, want: "labels"},
		{name: "empty pattern", mappings: []Mapping{{Class: "larger", Groups: []string{""}}}, want: "groups[0]"},
		{name: "pattern with a space", mappings: []Mapping{{Class: "larger", Labels: []string{"a b"}}}, want: "space"},
		{name: "too many mappings", mappings: tooMany, want: "at most 100"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			_, err := NewClassifier(tt.mappings)
			if !errors.Is(err, ErrInvalidMapping) {
				t.Fatalf("got %v, want ErrInvalidMapping", err)
			}
			if !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("got %q, want it to contain %q", err, tt.want)
			}
		})
	}
}

func TestClasses_BuiltInAndConfigured(t *testing.T) {
	c, err := NewClassifier(append(operatorMappings, Mapping{Class: "arc", Groups: []string{"arc"}}))
	if err != nil {
		t.Fatalf("NewClassifier: %v", err)
	}
	want := []string{"arc", ClassHosted, "larger", ClassNone, ClassSelfHosted, ClassUnknown, "vendor"}
	if got := c.Classes(); !slices.Equal(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

func TestPattern_Match(t *testing.T) {
	tests := []struct {
		pattern string
		label   string
		want    bool
	}{
		{pattern: "arc-*", label: "ARC-large", want: true},
		{pattern: "arc-*", label: "x-arc-large", want: false},
		{pattern: "arc-*", label: "arc-", want: true},
		{pattern: "ubuntu-latest", label: "Ubuntu-Latest", want: true},
		{pattern: "ubuntu-latest", label: "ubuntu-latest-xl", want: false},
		{pattern: "*-16core", label: "ubuntu-24.04-16core", want: true},
		{pattern: "ubuntu-24.04", label: "ubuntu-24x04", want: false},
		{pattern: "a*b*c", label: "aXXbYYc", want: true},
		{pattern: "*", label: "anything", want: true},
	}
	for _, tt := range tests {
		t.Run(tt.pattern+" "+tt.label, func(t *testing.T) {
			p, err := CompilePattern(tt.pattern)
			if err != nil {
				t.Fatalf("CompilePattern: %v", err)
			}
			if got := p.Match(tt.label); got != tt.want {
				t.Fatalf("got %v, want %v", got, tt.want)
			}
		})
	}
}

func TestCompilePattern_Rejected(t *testing.T) {
	tests := []struct {
		name    string
		pattern string
	}{
		{name: "empty", pattern: ""},
		{name: "too long", pattern: strings.Repeat("a", maxPatternLen+1)},
		{name: "newline", pattern: "arc-\n*"},
		{name: "tab", pattern: "arc\t*"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if _, err := CompilePattern(tt.pattern); !errors.Is(err, ErrPattern) {
				t.Fatalf("got %v, want ErrPattern", err)
			}
		})
	}
}

func TestPattern_ZeroValueMatchesNothing(t *testing.T) {
	var p Pattern
	if p.Match("") || p.Match("x") {
		t.Fatal("the zero Pattern matched, want no match")
	}
}
