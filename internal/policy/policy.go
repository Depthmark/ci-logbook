// Package policy decides, for each job, whether logbook keeps its log and in
// which retention class, from the ordered rules of a logbook/v1
// CapturePolicy file (ADR ci-logbook/0003).
//
// It fails closed: a file with an unknown key, a key this version cannot
// evaluate, a duplicate key or a second YAML document does not load, so a
// typo stops a rollout instead of narrowing capture. Every rule is
// evaluated; any enforced match wins, then any exclude, then the most
// complete capture mode, then file order. Every Decision carries the rules
// that matched and the SHA-256 of the file bytes.
package policy

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/depthmark/ci-logbook/internal/runner"
	"github.com/depthmark/ci-logbook/internal/yamlstrict"
)

const (
	// APIVersion is the only file version this package reads.
	APIVersion = "logbook/v1"
	// Kind is the only document kind this package reads.
	Kind = "CapturePolicy"
)

const (
	// maxRules bounds the rules evaluated for every job on the webhook path.
	maxRules = 500
	// maxValues bounds the values of one match key.
	maxValues = 100
	// maxFileBytes caps a policy file: 500 rules fit in well under 1 MiB.
	maxFileBytes = 1 << 20
)

// Mode is how much of a job logbook keeps.
type Mode string

const (
	// ModeMetadata keeps the job's record and no log.
	ModeMetadata Mode = "metadata"
	// ModeRaw keeps the log byte for byte as GitHub serves it.
	ModeRaw Mode = "raw"
)

// rank orders modes by completeness, so the most complete one wins a tie
// between rules of the same precedence.
func (m Mode) rank() int {
	if m == ModeRaw {
		return 1
	}
	return 0
}

// Match keys this version can evaluate. Any other key, such as
// repo.properties.*, is refused until it has a decoder and an evaluator.
const (
	keyRunnerClass  = "runner.class"
	keyRunnerLabels = "runner.labels"
)

var (
	// namePattern is the form of a rule name, which every decision logs.
	namePattern = regexp.MustCompile(`^[a-z0-9][a-z0-9._-]{0,62}$`)
	// classPattern is the form of a retention class, which names a bucket
	// or a container.
	classPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)
)

// ErrInvalid marks a policy file that does not load.
var ErrInvalid = errors.New("invalid capture policy")

// Input is what a rule can read about one job.
type Input struct {
	// RunnerClass is the class runner.Classifier gave the job's runner.
	RunnerClass string
	// Labels are the labels the job requested in runs-on.
	Labels []string
}

// Decision is what the policy decided for one job.
type Decision struct {
	// Mode is how much of the job to keep.
	Mode Mode
	// Class is the retention class of a raw capture, empty otherwise.
	Class string
	// Rules names every rule that matched, in file order.
	Rules []string
	// Rule names the rule that decided, empty when none matched.
	Rule string
	// PolicySHA256 is the hex SHA-256 of the policy file bytes.
	PolicySHA256 string
}

// Policy is a loaded CapturePolicy. It is safe for concurrent use.
type Policy struct {
	rules  []rule
	sha256 string
}

type rule struct {
	name     string
	enforced bool
	exclude  bool
	mode     Mode
	class    string
	classes  []string
	labels   []runner.Pattern
}

// matches reports whether every key of r matches in. A rule without match
// keys matches every job.
func (r *rule) matches(in Input) bool {
	if r.classes != nil && !slices.Contains(r.classes, in.RunnerClass) {
		return false
	}
	if r.labels != nil && !runner.MatchAny(r.labels, in.Labels) {
		return false
	}
	return true
}

// Load reads and parses the policy file at path. runnerClasses lists every
// class the runner classifier can return; a rule naming another class could
// never match, so it is refused.
func Load(path string, runnerClasses []string) (*Policy, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, fmt.Errorf("opening capture policy: %w", err)
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
	if err != nil {
		return nil, fmt.Errorf("reading capture policy %s: %w", path, err)
	}
	if len(data) > maxFileBytes {
		return nil, fmt.Errorf("%w: %s is over %d bytes", ErrInvalid, path, maxFileBytes)
	}
	p, err := Parse(data, runnerClasses)
	if err != nil {
		return nil, fmt.Errorf("%s: %w", path, err)
	}
	return p, nil
}

// Parse parses a policy file's bytes. See Load.
func Parse(data []byte, runnerClasses []string) (*Policy, error) {
	var doc fileYAML
	if err := yamlstrict.Decode(data, &doc); err != nil {
		return nil, fmt.Errorf("%w: %w", ErrInvalid, err)
	}
	switch {
	case doc.APIVersion != APIVersion:
		return nil, fmt.Errorf("%w: apiVersion must be %q (got %q)", ErrInvalid, APIVersion, doc.APIVersion)
	case doc.Kind != Kind:
		return nil, fmt.Errorf("%w: kind must be %q (got %q)", ErrInvalid, Kind, doc.Kind)
	case len(doc.Rules) == 0:
		return nil, fmt.Errorf("%w: rules must list at least one rule", ErrInvalid)
	case len(doc.Rules) > maxRules:
		return nil, fmt.Errorf("%w: rules must list at most %d rules (got %d)", ErrInvalid, maxRules, len(doc.Rules))
	}
	sum := sha256.Sum256(data)
	p := &Policy{sha256: hex.EncodeToString(sum[:])}
	seen := make(map[string]int, len(doc.Rules))
	for i, ry := range doc.Rules {
		r, err := ry.compile(runnerClasses)
		if err != nil {
			return nil, fmt.Errorf("%w: rules[%d]: %w", ErrInvalid, i, err)
		}
		if first, dup := seen[r.name]; dup {
			return nil, fmt.Errorf("%w: rules[%d]: name %q is already used by rules[%d]", ErrInvalid, i, r.name, first)
		}
		seen[r.name] = i
		p.rules = append(p.rules, r)
	}
	return p, nil
}

// SHA256 returns the hex SHA-256 of the policy file bytes.
func (p *Policy) SHA256() string { return p.sha256 }

// Len returns the number of rules.
func (p *Policy) Len() int { return len(p.rules) }

// Decide returns the decision for in. Every rule is evaluated, then:
//
//  1. any enforced match wins, and excludes are ignored;
//  2. otherwise any exclude match keeps metadata only;
//  3. otherwise the most complete capture mode wins;
//
// and a tie goes to the rule that comes first in the file. No match keeps
// metadata only.
func (p *Policy) Decide(in Input) Decision {
	var matched []*rule
	for i := range p.rules {
		if p.rules[i].matches(in) {
			matched = append(matched, &p.rules[i])
		}
	}
	d := Decision{Mode: ModeMetadata, Rules: []string{}, PolicySHA256: p.sha256}
	for _, r := range matched {
		d.Rules = append(d.Rules, r.name)
	}
	if w := strongest(matched, func(r *rule) bool { return r.enforced }); w != nil {
		return w.decide(d)
	}
	for _, r := range matched {
		if r.exclude {
			d.Rule = r.name
			return d
		}
	}
	if w := strongest(matched, func(r *rule) bool { return !r.exclude }); w != nil {
		return w.decide(d)
	}
	return d
}

// strongest returns the first rule of matched that keep accepts with the
// most complete mode, or nil.
func strongest(matched []*rule, keep func(*rule) bool) *rule {
	var best *rule
	for _, r := range matched {
		// A strict comparison keeps the earlier rule on a tie.
		if keep(r) && (best == nil || r.mode.rank() > best.mode.rank()) {
			best = r
		}
	}
	return best
}

func (r *rule) decide(d Decision) Decision {
	d.Mode, d.Class, d.Rule = r.mode, r.class, r.name
	return d
}

// fileYAML is a CapturePolicy file. Each field it lacks is a key the file
// may not hold.
type fileYAML struct {
	APIVersion string     `yaml:"apiVersion"`
	Kind       string     `yaml:"kind"`
	Rules      []ruleYAML `yaml:"rules"`
}

type ruleYAML struct {
	Name     string               `yaml:"name"`
	Enforced bool                 `yaml:"enforced"`
	Match    map[string]valueList `yaml:"match"`
	// When is decoded only to name it in the refusal: CEL arrives later.
	// Its Kind is not zero whenever the key is present, even as null.
	When    yaml.Node    `yaml:"when"`
	Capture *captureYAML `yaml:"capture"`
	Action  *string      `yaml:"action"`
}

type captureYAML struct {
	Mode  string `yaml:"mode"`
	Class string `yaml:"class"`
}

func (ry ruleYAML) compile(runnerClasses []string) (rule, error) {
	if !namePattern.MatchString(ry.Name) {
		return rule{}, fmt.Errorf("name must match %s (got %q)", namePattern, ry.Name)
	}
	r := rule{name: ry.Name, enforced: ry.Enforced}
	errorf := func(format string, args ...any) (rule, error) {
		return rule{}, fmt.Errorf("rule %q: "+format, append([]any{ry.Name}, args...)...)
	}
	if ry.When.Kind != 0 {
		return errorf("when is not supported by this logbook: CEL expressions cannot be evaluated yet, so state the condition under match")
	}
	switch {
	case ry.Capture != nil && ry.Action != nil:
		return errorf("set capture or action: exclude, not both")
	case ry.Action != nil:
		if *ry.Action != "exclude" {
			return errorf("action must be \"exclude\" (got %q)", *ry.Action)
		}
		if ry.Enforced {
			return errorf("an enforced rule cannot exclude: enforced rules say what must be kept")
		}
		r.exclude, r.mode = true, ModeMetadata
	case ry.Capture != nil:
		switch Mode(ry.Capture.Mode) {
		case ModeRaw:
			if !classPattern.MatchString(ry.Capture.Class) {
				return errorf("capture.class must match %s for mode raw (got %q)", classPattern, ry.Capture.Class)
			}
		case ModeMetadata:
			if ry.Capture.Class != "" {
				return errorf("capture.class must be empty for mode metadata (got %q)", ry.Capture.Class)
			}
		default:
			return errorf("capture.mode must be \"raw\" or \"metadata\" (got %q)", ry.Capture.Mode)
		}
		r.mode, r.class = Mode(ry.Capture.Mode), ry.Capture.Class
	default:
		return errorf("set capture or action: exclude")
	}

	keys := make([]string, 0, len(ry.Match))
	for k := range ry.Match {
		keys = append(keys, k)
	}
	slices.Sort(keys)
	for _, key := range keys {
		values := ry.Match[key]
		if len(values) == 0 || len(values) > maxValues {
			return errorf("match.%s must list 1 to %d values (got %d)", key, maxValues, len(values))
		}
		switch key {
		case keyRunnerClass:
			for _, v := range values {
				if !slices.Contains(runnerClasses, v) {
					return errorf("match.%s: %q is not a class this logbook assigns (known: %s)", key, v, strings.Join(runnerClasses, ", "))
				}
			}
			r.classes = slices.Clone(values)
		case keyRunnerLabels:
			patterns, err := runner.CompilePatterns(values)
			if err != nil {
				return errorf("match.%s%w", key, err)
			}
			r.labels = patterns
		default:
			return errorf("match key %q cannot be evaluated by this logbook (known: %s, %s)", key, keyRunnerClass, keyRunnerLabels)
		}
	}
	return r, nil
}

// valueList is a match value: one string, or a list of strings that OR.
type valueList []string

// UnmarshalYAML implements yaml.Unmarshaler. It accepts a scalar or a
// sequence of scalars, and refuses a mapping or a nested sequence.
func (v *valueList) UnmarshalYAML(node *yaml.Node) error {
	switch node.Kind {
	case yaml.ScalarNode:
		var s string
		if err := node.Decode(&s); err != nil {
			return err
		}
		*v = valueList{s}
		return nil
	case yaml.SequenceNode:
		out := make(valueList, 0, len(node.Content))
		for _, item := range node.Content {
			if item.Kind != yaml.ScalarNode {
				return fmt.Errorf("line %d: a match value must be a string", item.Line)
			}
			out = append(out, item.Value)
		}
		*v = out
		return nil
	default:
		return fmt.Errorf("line %d: a match value must be a string or a list of strings", node.Line)
	}
}
