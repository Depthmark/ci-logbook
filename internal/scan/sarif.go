package scan

import (
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
)

const (
	// shortcut: an answer is read whole, so one over 16 MiB, about 20,000
	// findings, is a failed scan; decode it as a stream when a log needs more.
	maxSARIFBytes = 16 << 20

	// unknownRule stands for a rule ID that is missing or not an ID.
	unknownRule = "unknown"
)

// errNotSARIF says no more on purpose: a JSON error can quote its input.
var errNotSARIF = errors.New("it is not a SARIF 2.1.0 file with results")

// rulePattern is an identifier or a short name. A finding is never dropped
// for its rule ID, only renamed.
var rulePattern = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9 ._:/-]{0,127}$`)

// sarif is what logbook reads of a SARIF file. The fields that can hold the
// secret, such as message, snippet and partialFingerprints, are not here.
type sarif struct {
	Version string `json:"version"`
	Runs    []struct {
		// Results is null or absent when the scanner scanned nothing, and
		// empty when it found nothing.
		Results *[]struct {
			RuleID    string `json:"ruleId"`
			Locations []struct {
				PhysicalLocation struct {
					Region struct {
						StartLine int64 `json:"startLine"`
					} `json:"region"`
				} `json:"physicalLocation"`
			} `json:"locations"`
		} `json:"results"`
	} `json:"runs"`
}

// readSARIF returns the findings in the file name of root.
func readSARIF(root *os.Root, name string) ([]Finding, error) {
	f, err := root.Open(name)
	if err != nil {
		return nil, err
	}
	defer func() { _ = f.Close() }()
	data, err := io.ReadAll(io.LimitReader(f, maxSARIFBytes+1))
	if err != nil {
		return nil, err
	}
	if len(data) > maxSARIFBytes {
		return nil, fmt.Errorf("it is over %d bytes", maxSARIFBytes)
	}
	return parseSARIF(data)
}

func parseSARIF(data []byte) ([]Finding, error) {
	var doc sarif
	if err := json.Unmarshal(data, &doc); err != nil || doc.Version != "2.1.0" || len(doc.Runs) == 0 {
		return nil, errNotSARIF
	}
	var findings []Finding
	for _, run := range doc.Runs {
		if run.Results == nil {
			return nil, errNotSARIF
		}
		for _, r := range *run.Results {
			f := Finding{Rule: r.RuleID}
			if !rulePattern.MatchString(f.Rule) {
				f.Rule = unknownRule
			}
			if len(r.Locations) > 0 {
				f.Line = max(r.Locations[0].PhysicalLocation.Region.StartLine, 0)
			}
			findings = append(findings, f)
		}
	}
	return findings, nil
}
