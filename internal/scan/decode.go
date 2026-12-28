package scan

import (
	"bufio"
	"bytes"
	"encoding/hex"
	"errors"
	"io"
	"regexp"
	"slices"
)

const (
	// maxLine bounds the memory a line takes. A longer one is read in pieces,
	// and a text cut there becomes two.
	maxLine = 1 << 20
	// minText is the shortest text worth a scan. Under it, checksums and
	// numbers that are no text start to look like some.
	minText = 16
	// minTail is the shortest end of a line that the next one can go on with.
	// Under it, it is a number of its own, such as an exit code.
	minTail = 8
	// maxText bounds the memory a text takes. A longer one becomes two.
	maxText = 1 << 20
	// maxDecoded keeps a 5 GiB log and its texts under the spool's 6 GiB, past
	// which the kubelet evicts the pod.
	// shortcut: a text past it is not decoded; raise both when a real log gets
	// there.
	maxDecoded = 256 << 20
)

var (
	// stamp is what GitHub writes before each line.
	stamp = regexp.MustCompile(`^\d{4}-\d\d-\d\dT[\d:.]+Z `)
	// dump is a line of xxd, hexdump -C or od, whose first column counts bytes
	// and whose last one can repeat them as text.
	dump = regexp.MustCompile(`^[0-9a-f]{6,8}(?:: ((?:[0-9a-f]{2,4} ?)+)| +((?:[0-9a-f]{2,3}(?: +|$))+))`)
)

// decode copies log to w and returns log's size. A text that log holds as hex
// or as decimal bytes, on one line or over several, is added in clear after
// its last line, on that line: GitHub masks neither form, and no scanner reads
// both. Numbers that can be either are read as both. No line is added or
// removed, so a finding keeps its line number.
func decode(w io.Writer, log io.Reader) (int64, error) {
	in, out := bufio.NewReaderSize(log, maxLine), bufio.NewWriter(w)
	hexText, decimalText := text{parse: parseHex}, text{parse: parseDecimal}
	var size int64
	room := maxDecoded
	// show adds the texts that ended before line n. bufio.Writer keeps its
	// first error.
	show := func(n int) {
		for _, t := range []*text{&hexText, &decimalText} {
			for len(t.found) > 0 && t.found[0].line < n {
				added := ` decoded_secret="` + t.found[0].clear + `"`
				if room -= len(added); room >= 0 {
					_, _ = out.WriteString(added)
				}
				t.found = t.found[1:]
			}
		}
	}
	// A newline waits for the texts of its line, which end on a later one.
	newline := false
	for n := 0; ; n++ {
		line, err := in.ReadSlice('\n')
		size += int64(len(line))
		if err != nil && !errors.Is(err, io.EOF) && !errors.Is(err, bufio.ErrBufferFull) {
			return size, err
		}
		held := bytesOf(line)
		hexText.add(n, held)
		decimalText.add(n, held)
		if errors.Is(err, io.EOF) {
			hexText.end()
			decimalText.end()
		}
		show(n)
		if newline {
			_ = out.WriteByte('\n')
		}
		line, newline = bytes.CutSuffix(line, []byte("\n"))
		if _, err := out.Write(line); err != nil {
			return size, err
		}
		show(n + 1)
		if errors.Is(err, io.EOF) {
			return size, out.Flush()
		}
	}
}

// bytesOf returns line without GitHub's timestamp, its end, and the columns of
// a dump that are not its bytes.
func bytesOf(line []byte) []byte {
	line = bytes.TrimRight(line[len(stamp.Find(line)):], "\r\n")
	if m := dump.FindSubmatch(line); m != nil {
		return slices.Concat(m[1], m[2])
	}
	return line
}

func isSeparator(r rune) bool {
	return (r < '0' || r > '9') && (r < 'a' || r > 'z') && (r < 'A' || r > 'Z')
}

// text gathers the bytes that lines spell in one encoding, for as long as they
// are printable.
type text struct {
	// parse adds the bytes of token to dst, and none when it is not in this
	// encoding.
	parse  func(dst, token []byte) []byte
	parsed []byte
	// clear is the text so far, whose last byte is on line.
	clear []byte
	line  int
	// tail is whether the text began after other tokens of its line.
	tail  bool
	found []foundText
}

type foundText struct {
	line  int
	clear string
}

// add reads the line n. The text goes on over a line end only when all of the
// next line is bytes: a line that starts with a number is not part of a dump.
func (t *text) add(n int, line []byte) {
	if t.tail && len(t.clear) < minTail || !t.isBytes(line) {
		t.end()
	}
	t.tail = false
	for token := range bytes.FieldsFuncSeq(line, isSeparator) {
		t.addToken(n, token)
	}
}

func (t *text) isBytes(line []byte) bool {
	for token := range bytes.FieldsFuncSeq(line, isSeparator) {
		if t.parsed = t.parse(t.parsed[:0], token); len(t.parsed) == 0 {
			return false
		}
	}
	return true
}

func (t *text) addToken(n int, token []byte) {
	t.parsed = t.parse(t.parsed[:0], token)
	if len(t.parsed) == 0 {
		t.end()
	}
	for _, b := range t.parsed {
		switch {
		case b == '\n' || b == '\r' || b == '\t':
			// A private key has line ends, and the log's lines must not move.
			b = ' '
		case b < ' ' || b > '~':
			t.end()
			continue
		}
		t.clear, t.line = append(t.clear, b), n
		if len(t.clear) == maxText {
			t.end()
		}
	}
}

// end keeps the text so far if it can be one. Bytes that only go up, or stay
// the same, are a count or padding.
func (t *text) end() {
	if len(t.clear) >= minText && !slices.IsSorted(t.clear) {
		t.found = append(t.found, foundText{line: t.line, clear: string(t.clear)})
	}
	t.clear, t.tail = t.clear[:0], true
}

// parseHex reads one byte or more, with or without the 0x or \x of a list.
func parseHex(dst, token []byte) []byte {
	token = bytes.TrimPrefix(bytes.TrimPrefix(token, []byte("0x")), []byte("x"))
	decoded, err := hex.AppendDecode(dst, token)
	if err != nil {
		return dst
	}
	return decoded
}

func parseDecimal(dst, token []byte) []byte {
	n := 0
	for _, c := range token {
		if c < '0' || c > '9' || n > 255 {
			return dst
		}
		n = n*10 + int(c-'0')
	}
	if n > 255 {
		return dst
	}
	return append(dst, byte(n))
}
