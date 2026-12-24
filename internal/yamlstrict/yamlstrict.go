// Package yamlstrict decodes a YAML file that changes what logbook does, its
// configuration or a capture policy, so that a typo stops it from starting
// instead of turning into a silent default (configuration/3). It follows the
// contract of github-sts internal/yamlstrict.
package yamlstrict

import (
	"bytes"
	"errors"
	"fmt"
	"io"

	"gopkg.in/yaml.v3"
)

// ErrEmpty marks a file that holds no YAML document.
var ErrEmpty = errors.New("a YAML document is required")

// ErrMultipleDocuments marks a file that holds more than one YAML document.
var ErrMultipleDocuments = errors.New("only one YAML document is allowed")

// Decode decodes exactly one non-empty YAML document into destination. It
// refuses a field that destination's yaml tags do not name, and yaml.v3
// refuses a mapping key given twice.
func Decode(data []byte, destination any) error {
	decoder := yaml.NewDecoder(bytes.NewReader(data))
	decoder.KnownFields(true)
	if err := decoder.Decode(destination); err != nil {
		if errors.Is(err, io.EOF) {
			return ErrEmpty
		}
		return err
	}

	var extra yaml.Node
	err := decoder.Decode(&extra)
	if err == nil {
		return ErrMultipleDocuments
	}
	if !errors.Is(err, io.EOF) {
		return fmt.Errorf("reading past the first document: %w", err)
	}
	return nil
}
