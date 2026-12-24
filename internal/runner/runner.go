// Package runner names the class of runner that ran a GitHub Actions job.
// A workflow_job payload has no runner-type field, so the class comes from
// what it does carry: the labels the job requested, the runner's name and its
// group. Configured mappings go first, in order, for runners only an
// operator can recognise, such as larger, ARC and vendor runners; built-in
// rules then name standard GitHub-hosted runners, self-hosted runners, and
// jobs no runner picked up.
package runner

import (
	"errors"
	"fmt"
	"regexp"
	"slices"

	"github.com/google/go-github/v93/github"
)

// Built-in classes. A configured mapping may not reuse one of these names,
// so each name means one thing in every policy file.
const (
	// ClassHosted is a standard GitHub-hosted runner, which GitHub reports in
	// its "GitHub Actions" runner group. Larger runners sit in an
	// organization's own groups, so they need a mapping.
	ClassHosted = "github-hosted"
	// ClassSelfHosted is any other runner that picked the job up, including
	// ARC and vendor runners that no mapping names.
	ClassSelfHosted = "self-hosted"
	// ClassUnknown is a runner the payload names without a group, so no rule
	// can tell where it ran.
	ClassUnknown = "unknown"
	// ClassNone is a job no runner picked up, such as one cancelled while
	// queued. It has no log.
	ClassNone = "none"
)

// hostedGroupName is the runner group GitHub reports for its standard hosted
// runners, as in octokit/webhooks payload-examples workflow_job/completed.*.
const hostedGroupName = "GitHub Actions"

// maxMappings bounds the mappings evaluated for every job.
const maxMappings = 100

// classPattern is the form of a class name. Class names appear in policy
// files, logs and, later, metric labels, so they stay short and plain.
var classPattern = regexp.MustCompile(`^[a-z][a-z0-9-]{0,62}$`)

// ErrInvalidMapping marks a mapping NewClassifier refuses.
var ErrInvalidMapping = errors.New("invalid runner class mapping")

// Job is what the classifier reads from a workflow_job payload.
type Job struct {
	// Labels are the labels the job requested in runs-on.
	Labels []string
	// RunnerID is zero when no runner picked the job up.
	RunnerID int64
	// RunnerName is empty when no runner picked the job up.
	RunnerName string
	// GroupName is the runner's group, empty when the payload names none.
	GroupName string
}

// FromWorkflowJob returns the fields of j the classifier reads.
func FromWorkflowJob(j *github.WorkflowJob) Job {
	return Job{
		Labels:     j.Labels,
		RunnerID:   j.GetRunnerID(),
		RunnerName: j.GetRunnerName(),
		GroupName:  j.GetRunnerGroupName(),
	}
}

// Mapping is one configured class, as the configuration file states it. It
// matches a job when every key it sets matches, and a key matches when any
// one of its patterns does, as in a capture rule.
type Mapping struct {
	// Class is the name the mapping gives the runners it matches.
	Class string
	// Labels match the labels the job requested.
	Labels []string
	// Groups match the runner's group name.
	Groups []string
}

type mapping struct {
	class  string
	labels []Pattern
	groups []Pattern
}

func (m mapping) matches(j Job) bool {
	if len(m.labels) > 0 && !MatchAny(m.labels, j.Labels) {
		return false
	}
	if len(m.groups) > 0 && !MatchAny(m.groups, []string{j.GroupName}) {
		return false
	}
	return true
}

// Classifier names the class of a job's runner. It is safe for concurrent
// use.
type Classifier struct {
	mappings []mapping
	classes  []string
}

// NewClassifier returns a Classifier that tries mappings in order before the
// built-in rules. It refuses, with ErrInvalidMapping, a class name outside
// ^[a-z][a-z0-9-]{0,62}$ or reserved for a built-in class, a mapping that sets
// neither labels nor groups, an invalid pattern, and more than 100 mappings.
func NewClassifier(mappings []Mapping) (*Classifier, error) {
	if len(mappings) > maxMappings {
		return nil, fmt.Errorf("%w: at most %d mappings are allowed (got %d)", ErrInvalidMapping, maxMappings, len(mappings))
	}
	c := &Classifier{classes: []string{ClassHosted, ClassNone, ClassSelfHosted, ClassUnknown}}
	for i, m := range mappings {
		compiled, err := compileMapping(m)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		c.mappings = append(c.mappings, compiled)
		if !slices.Contains(c.classes, m.Class) {
			c.classes = append(c.classes, m.Class)
		}
	}
	slices.Sort(c.classes)
	return c, nil
}

func compileMapping(m Mapping) (mapping, error) {
	switch {
	case !classPattern.MatchString(m.Class):
		return mapping{}, fmt.Errorf("%w: name must match %s (got %q)", ErrInvalidMapping, classPattern, m.Class)
	case isBuiltIn(m.Class):
		return mapping{}, fmt.Errorf("%w: name %q is a built-in class", ErrInvalidMapping, m.Class)
	case m.Labels == nil && m.Groups == nil:
		return mapping{}, fmt.Errorf("%w: class %q sets neither labels nor groups, so it would match every runner", ErrInvalidMapping, m.Class)
	}
	out := mapping{class: m.Class}
	var err error
	if m.Labels != nil {
		if out.labels, err = CompilePatterns(m.Labels); err != nil {
			return mapping{}, fmt.Errorf("%w: class %q: labels%w", ErrInvalidMapping, m.Class, err)
		}
	}
	if m.Groups != nil {
		if out.groups, err = CompilePatterns(m.Groups); err != nil {
			return mapping{}, fmt.Errorf("%w: class %q: groups%w", ErrInvalidMapping, m.Class, err)
		}
	}
	return out, nil
}

func isBuiltIn(class string) bool {
	switch class {
	case ClassHosted, ClassSelfHosted, ClassUnknown, ClassNone:
		return true
	}
	return false
}

// Classify returns the class of the runner that ran j.
func (c *Classifier) Classify(j Job) string {
	// A job no runner picked up has no log, whatever it asked for.
	if j.RunnerID == 0 && j.RunnerName == "" {
		return ClassNone
	}
	for _, m := range c.mappings {
		if m.matches(j) {
			return m.class
		}
	}
	switch j.GroupName {
	case hostedGroupName:
		return ClassHosted
	case "":
		return ClassUnknown
	default:
		return ClassSelfHosted
	}
}

// Classes returns every class Classify can return, sorted: the built-in
// classes and each configured one. A capture policy that names any other
// class would never match, so it does not load.
func (c *Classifier) Classes() []string {
	return slices.Clone(c.classes)
}
