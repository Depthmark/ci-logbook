package scan

import (
	"bytes"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"os"
	"regexp"
	"slices"
	"strings"
	"testing"
	"testing/iotest"
	"testing/synctest"
)

var added = regexp.MustCompile(` decoded_secret="[^"]*"`)

// logOf writes lines as GitHub does.
func logOf(lines ...string) string {
	var b strings.Builder
	for i, l := range lines {
		fmt.Fprintf(&b, "2026-12-24T14:36:%02d.0000000Z %s\n", i%60, l)
	}
	return b.String()
}

func decoded(t *testing.T, log string) string {
	t.Helper()
	var out strings.Builder
	size, err := decode(&out, strings.NewReader(log))
	if err != nil || size != int64(len(log)) {
		t.Fatalf("got %d bytes, %v, want the log's %d", size, err, len(log))
	}
	if left := added.ReplaceAllString(out.String(), ""); left != log {
		t.Fatalf("without what decode added, got\n%q\nwant the log\n%q", left, log)
	}
	return out.String()
}

// each formats every byte of s.
func each(format, sep, s string) string {
	var parts []string
	for _, c := range []byte(s) {
		parts = append(parts, fmt.Sprintf(format, c))
	}
	return strings.Join(parts, sep)
}

// rows cuts s every n bytes, and has write make a line of each part.
func rows(n int, s string, write func(offset int, part string) string) []string {
	var out []string
	for i := 0; i < len(s); i += n {
		out = append(out, write(i, s[i:min(i+n, len(s))]))
	}
	return out
}

func TestDecode_FindsWhatALogHides(t *testing.T) {
	dumped := hex.EncodeToString([]byte(secret))
	tests := []struct {
		name  string
		lines []string
	}{
		{"numbers in a list", []string{"TOKEN [" + each("%d", ", ", secret) + "]"}},
		{"numbers, one a line", strings.Split(each("%d", "\n", secret), "\n")},
		{"numbers, od -An -tu1", rows(16, secret, func(_ int, p string) string { return each(" %3d", "", p) })},
		{"numbers, od -tu1", rows(16, secret, func(at int, p string) string { return fmt.Sprintf("%07o", at) + each("  %3d", "", p) })},
		{"hex on one line", []string{"TOKEN=" + dumped}},
		{"hex in capitals", []string{strings.ToUpper(dumped)}},
		{"hex, xxd -p", rows(60, dumped, func(_ int, p string) string { return p })},
		{"hex, od -An -tx1", rows(16, secret, func(_ int, p string) string { return each(" %02x", "", p) })},
		{"hex, od -tx1", rows(16, secret, func(at int, p string) string { return fmt.Sprintf("%07o", at) + each(" %02x", "", p) })},
		{"hex, hexdump -C", rows(16, secret, func(at int, p string) string {
			return fmt.Sprintf("%08x  %-24s %-24s |%s|", at, each("%02x", " ", p[:min(8, len(p))]), each("%02x", " ", p[min(8, len(p)):]), p)
		})},
		{"hex, xxd", rows(16, secret, func(at int, p string) string {
			var words []string
			for i := 0; i < len(p); i += 2 {
				words = append(words, hex.EncodeToString([]byte(p[i:min(i+2, len(p))])))
			}
			return fmt.Sprintf("%08x: %-39s  %s", at, strings.Join(words, " "), p)
		})},
		{"hex, 0x41, 0x42", []string{"{" + each("0x%02x", ", ", secret) + "}"}},
		{`hex, \x41\x42`, []string{`"` + each(`\x%02x`, "", secret) + `"`}},
		{"hex, 41-42", []string{each("%02X", "-", secret)}},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := strings.Split(decoded(t, logOf(append(append([]string{"exit code 45"}, tt.lines...), "65 files changed")...)), "\n")
			last := len(tt.lines) // after "exit code 45"
			if want := ` decoded_secret="` + secret + `"`; !strings.HasSuffix(got[last], want) {
				t.Errorf("line %d is %q, want it to end with %q", last+1, got[last], want)
			}
		})
	}
}

func TestDecode_Text(t *testing.T) {
	tests := []struct{ name, log, want string }{
		{"line ends become spaces", hex.EncodeToString([]byte("-----BEGIN KEY-----\nMIIE\r\n\tend")) + "\n", "-----BEGIN KEY----- MIIE   end"},
		{"it ends with the log", each("%d", " ", secret), secret},
		{"Windows line ends", each("%d", "\r\n", secret) + "\r\n", secret},
		{"empty lines within", each("%d", "\n\n", secret) + "\n", secret},
		{"the rest of a line that holds other bytes", "00 01 " + each("%02x", " ", secret) + " ff\n", secret},
		{"a line over the buffer", strings.Repeat("x", maxLine+10) + " " + each("%d", " ", secret) + "\n", secret},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			if got, want := added.FindAllString(decoded(t, tt.log), -1), ` decoded_secret="`+tt.want+`"`; !slices.Contains(got, want) {
				t.Errorf("got %q, want %q among them", got, want)
			}
		})
	}
}

func TestDecode_LeavesTheRestAlone(t *testing.T) {
	var count []string
	for i := range 300 {
		count = append(count, fmt.Sprint(i))
	}
	for name, log := range map[string]string{
		"nothing":            "",
		"no line end":        "make build",
		"a build":            logOf("##[group]Run make", "\x1b[36;1mmake\x1b[0m", "ok  	example.com/a	1.234s	coverage: 87.5% of statements", "", "done"),
		"a checksum":         logOf("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855  a.tar.gz"),
		"a count":            logOf(count...),
		"a count, on a line": logOf(strings.Join(count, " ")),
		"zeros":              logOf(strings.Repeat("0 ", 100), strings.Repeat("30", 100)),
		"a short text":       logOf(each("%d", " ", secret[:minText-1])),
		"bytes over 255":     logOf(each("%d", " 999 ", secret)),
		"no text at all":     "\x00\xff\xfe" + strings.Repeat("\n", 5),
	} {
		t.Run(name, func(t *testing.T) {
			if got := decoded(t, log); got != log {
				t.Errorf("got %q, want the log as it is", got)
			}
		})
	}
}

func TestDecode_Errors(t *testing.T) {
	broken := errors.New("broken")
	if _, err := decode(io.Discard, io.MultiReader(strings.NewReader("one\n"), iotest.ErrReader(broken))); !errors.Is(err, broken) {
		t.Errorf("reading: got %v, want %v", err, broken)
	}
	full, err := os.Open(os.DevNull) // for reading only
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = full.Close() }()
	for _, lines := range []int{1, 10_000} { // under the buffer, and over it
		if _, err := decode(full, strings.NewReader(strings.Repeat("one\n", lines))); err == nil {
			t.Errorf("writing %d lines: got no error", lines)
		}
	}
}

func TestScan_Decode(t *testing.T) {
	log := logOf("one", each("%d", " ", secret), "three")
	synctest.Test(t, func(t *testing.T) {
		f := newFixture(t, "fake")
		f.pool.decode, f.pool.store = true, store{log: log}
		f.answer(t, 0, func(got []byte) (string, string) {
			if !bytes.Contains(got, []byte(secret)) || bytes.Count(got, []byte("\n")) != 3 {
				t.Errorf("the scanner read %q, want the secret in clear, in 3 lines", got)
			}
			return ".sarif", oneFinding
		})
		report, err := f.pool.Scan(t.Context(), t.Context(), key)
		if err != nil || report.Results[0].Status != StatusOK || report.Bytes != int64(len(log)) {
			t.Fatalf("got %+v, %v, want ok and the size of the log, %d", report, err, len(log))
		}
		f.requireEmpty(t)
	})
}
