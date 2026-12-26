package telemetry_test

import (
	"encoding/json"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/depthmark/ci-logbook/internal/telemetry"
)

// The chart's dashboards read logbook's log lines. A line or a key that gets
// another name would leave a panel empty, and nobody would be told.
func TestDashboards_ReadLinesLogbookWrites(t *testing.T) {
	files, err := filepath.Glob("../../deploy/helm/ci-logbook/dashboards/*.json")
	if err != nil || len(files) == 0 {
		t.Fatalf("no dashboard found: %v", err)
	}
	source := goSource(t, "..")
	for _, file := range files {
		t.Run(filepath.Base(file), func(t *testing.T) { checkDashboard(t, file, source) })
	}
}

func checkDashboard(t *testing.T, file, source string) {
	raw, err := os.ReadFile(file)
	if err != nil {
		t.Fatal(err)
	}
	type query struct{ Expr string }
	var dashboard struct {
		Panels []struct {
			Title           string
			Targets         []query
			Transformations []struct {
				Options struct{ JSONPaths []struct{ Path string } }
			}
		}
		Annotations struct{ List []query }
	}
	if err := json.Unmarshal(raw, &dashboard); err != nil {
		t.Fatal(err)
	}

	queries := dashboard.Annotations.List
	parsed := regexp.MustCompile(`\| json ([a-z_, ]+)`)
	for _, p := range dashboard.Panels {
		var keys []string
		for _, q := range p.Targets {
			queries = append(queries, q)
			for _, m := range parsed.FindAllStringSubmatch(q.Expr, -1) {
				keys = append(keys, strings.Split(m[1], ",")...)
			}
		}
		for _, tr := range p.Transformations {
			for _, path := range tr.Options.JSONPaths {
				keys = append(keys, path.Path)
			}
		}
		for _, key := range keys {
			if key = strings.TrimSpace(key); key != "msg" && !telemetry.Allowed(key) {
				t.Errorf("panel %q reads the key %q, which no line about a job has", p.Title, key)
			}
		}
	}

	message := regexp.MustCompile(`"msg":"\(?([^")]+)`)
	found := 0
	for _, q := range queries {
		for _, m := range message.FindAllStringSubmatch(q.Expr, -1) {
			for msg := range strings.SplitSeq(m[1], "|") {
				found++
				if !strings.Contains(source, `"`+msg+`"`) {
					t.Errorf("a query looks for the message %q, which logbook does not write", msg)
				}
			}
		}
	}
	if found == 0 {
		t.Error("no query looks for a message: this test reads the file wrongly")
	}
}

// goSource returns the Go files under dir, without the tests and the comments,
// which name messages too.
func goSource(t *testing.T, dir string) string {
	t.Helper()
	comment := regexp.MustCompile(`//.*`)
	var b strings.Builder
	err := filepath.WalkDir(dir, func(path string, _ fs.DirEntry, err error) error {
		if err != nil || !strings.HasSuffix(path, ".go") || strings.HasSuffix(path, "_test.go") {
			return err
		}
		src, err := os.ReadFile(path)
		b.Write(comment.ReplaceAll(src, nil))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
	return b.String()
}
