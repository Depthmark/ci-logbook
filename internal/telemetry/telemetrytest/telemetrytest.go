// Package telemetrytest checks the log lines about a job.
package telemetrytest

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/depthmark/ci-logbook/internal/telemetry"
)

// CheckLines fails t when a JSON line in logs that names a job has no trace_id
// or a key outside the list of package telemetry.
func CheckLines(t testing.TB, logs string) {
	t.Helper()
	for text := range strings.Lines(logs) {
		var line map[string]any
		if err := json.Unmarshal([]byte(text), &line); err != nil {
			t.Errorf("log line %q: %v", text, err)
			continue
		}
		if _, ok := line["job_id"]; !ok {
			continue
		}
		if id, _ := line["trace_id"].(string); id == "" {
			t.Errorf("a line about a job has no trace_id: %s", text)
		}
		for key := range line {
			if key != "time" && key != "level" && key != "msg" && !telemetry.Allowed(key) {
				t.Errorf("a line about a job has the key %q, which package telemetry does not list: %s", key, text)
			}
		}
	}
}
