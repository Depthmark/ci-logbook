package runner

import (
	"errors"
	"fmt"
	"regexp"
	"strings"
	"unicode"
)

// maxPatternLen caps a label or group pattern. GitHub caps a runner label at
// 100 characters and a runner group name at 64; the margin leaves room for
// wildcards without letting a configuration file carry an unbounded string.
const maxPatternLen = 256

// ErrPattern marks a label or group pattern that cannot be compiled.
var ErrPattern = errors.New("invalid pattern")

// Pattern matches a whole runner label or group name, case-insensitively, as
// GitHub compares labels. '*' matches any run of characters, none included,
// and is the only wildcard: "arc-*" matches "ARC-large" but not
// "x-arc-large" (ADR ci-logbook/0003).
type Pattern struct {
	raw string
	re  *regexp.Regexp
}

// CompilePattern returns the Pattern s states. It refuses an empty pattern, a
// pattern over 256 characters and one with a control or space character,
// which no label or group name holds.
func CompilePattern(s string) (Pattern, error) {
	switch {
	case s == "":
		return Pattern{}, fmt.Errorf("%w: a pattern must not be empty", ErrPattern)
	case len(s) > maxPatternLen:
		return Pattern{}, fmt.Errorf("%w: a pattern must be at most %d characters (got %d)", ErrPattern, maxPatternLen, len(s))
	case strings.IndexFunc(s, func(r rune) bool { return unicode.IsControl(r) || unicode.IsSpace(r) }) >= 0:
		return Pattern{}, fmt.Errorf("%w: %q holds a space or a control character", ErrPattern, s)
	}
	parts := strings.Split(s, "*")
	for i, part := range parts {
		parts[i] = regexp.QuoteMeta(part)
	}
	// Anchored on both ends, so the whole label must match (security/2).
	re, err := regexp.Compile("(?i)^(?:" + strings.Join(parts, ".*") + ")$")
	if err != nil {
		return Pattern{}, fmt.Errorf("%w: %q: %w", ErrPattern, s, err)
	}
	return Pattern{raw: s, re: re}, nil
}

// Match reports whether label matches the whole pattern.
func (p Pattern) Match(label string) bool {
	return p.re != nil && p.re.MatchString(label)
}

// String returns the pattern as it was written.
func (p Pattern) String() string { return p.raw }

// CompilePatterns compiles each of values, and refuses an empty list: a key
// that lists nothing would match nothing, silently.
func CompilePatterns(values []string) ([]Pattern, error) {
	if len(values) == 0 {
		return nil, fmt.Errorf("%w: at least one pattern is required", ErrPattern)
	}
	patterns := make([]Pattern, 0, len(values))
	for i, v := range values {
		p, err := CompilePattern(v)
		if err != nil {
			return nil, fmt.Errorf("[%d]: %w", i, err)
		}
		patterns = append(patterns, p)
	}
	return patterns, nil
}

// MatchAny reports whether any of labels matches any of patterns.
func MatchAny(patterns []Pattern, labels []string) bool {
	for _, label := range labels {
		for _, p := range patterns {
			if p.Match(label) {
				return true
			}
		}
	}
	return false
}
