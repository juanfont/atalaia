package detector

import (
	"encoding/base64"
	"net/url"
	"strings"
)

// locator places values in a diff's added lines. It reads the diff once
// and decodes its base64 once, when first needed: an embedded image can
// hold hundreds of chance matches, each to be placed.
type locator struct {
	blocks  []AddedBlock
	decoded []decodedRun
	ready   bool // decoded is filled
}

// decodedRun is the text a run of base64 decodes to, and its line.
type decodedRun struct {
	path string
	line int
	text string
}

func newLocator(diff []byte) *locator { return &locator{blocks: WalkDiff(diff)} }

// line finds the first added line holding needle.
func (l *locator) line(needle string) (string, int) {
	if needle == "" || strings.Contains(needle, "\n") {
		return "", 0
	}
	return l.whole(needle)
}

// whole finds a value, of one line or more, whole inside one contiguous
// run of added lines and returns the line it starts on.
func (l *locator) whole(value string) (string, int) {
	for _, block := range l.blocks {
		if i := strings.Index(block.Content, value); i >= 0 {
			return block.Path, block.StartLine + strings.Count(block.Content[:i], "\n")
		}
	}
	return "", 0
}

// lineWith finds the first added line holding both needle and host.
func (l *locator) lineWith(needle, host string) (string, int) {
	for _, block := range l.blocks {
		if !strings.Contains(block.Content, needle) {
			continue
		}
		for i, line := range strings.Split(block.Content, "\n") {
			if strings.Contains(line, needle) && strings.Contains(line, host) {
				return block.Path, block.StartLine + i
			}
		}
	}
	return "", 0
}

// encoded finds the first added line whose base64 decodes to text
// holding value whole.
func (l *locator) encoded(value string) (string, int) {
	if value == "" {
		return "", 0
	}
	for _, d := range l.decodedRuns() {
		if strings.Contains(d.text, value) {
			return d.path, d.line
		}
	}
	return "", 0
}

// rewritten places a trufflehog stdin value in the diff. trufflehog does
// not report positions on stdin, and its value is not always text from
// the diff: it rewrites connection URLs (adds the default port, drops
// the path and query), returns multi-line values whole, and looks
// inside base64.
//
// Each fallback must be confirmed, because a wrong line hands the model
// the wrong context, and a decoy planted earlier in the diff could steer
// a real secret toward a dismissal:
//   - a multi-line value matches only whole, inside one run of added
//     lines, never by its first line alone;
//   - a URL's "user:password@" or password counts only on a line that
//     also holds the URL's host;
//   - a decoded value counts only on a line whose base64 decodes to
//     text holding it whole or, for a URL, its password and host on one
//     line.
//
// Anything unconfirmed stays unlocated. The value itself is kept as the
// match.
func (l *locator) rewritten(raw string) (string, int) {
	value := strings.TrimRight(raw, "\n")
	if value == "" {
		return "", 0
	}
	if file, line := l.whole(value); file != "" {
		return file, line
	}
	var host string
	var creds []string
	if !strings.Contains(value, "\n") {
		host, creds = credentials(value)
	}
	for _, c := range creds {
		if file, line := l.lineWith(c, host); file != "" {
			return file, line
		}
	}
	if file, line := l.encoded(value); file != "" {
		return file, line
	}
	for _, c := range creds {
		for _, d := range l.decodedRuns() {
			if !strings.Contains(d.text, c) {
				continue
			}
			for line := range strings.SplitSeq(d.text, "\n") {
				if strings.Contains(line, c) && strings.Contains(line, host) {
					return d.path, d.line
				}
			}
		}
	}
	return "", 0
}

// credentials returns a connection URL's host and the forms its password
// may be written in, the surest first, or nothing for any other value.
func credentials(raw string) (host string, forms []string) {
	u, err := url.Parse(raw)
	if err != nil || u.User == nil || u.Hostname() == "" {
		return "", nil
	}
	pw, ok := u.User.Password()
	if !ok || pw == "" {
		return "", nil
	}
	forms = []string{u.User.String() + "@"}
	if enc, ok := userinfoPassword(raw); ok {
		forms = append(forms, enc)
	}
	return u.Hostname(), append(forms, pw)
}

// minBase64Run is the shortest run worth decoding, as in trufflehog.
const minBase64Run = 20

var urlToStdBase64 = strings.NewReplacer("-", "+", "_", "/")

// decodedRuns is every run of base64 in the added lines, standard or
// URL-safe, padded or not, as the text it decodes to.
func (l *locator) decodedRuns() []decodedRun {
	if l.ready {
		return l.decoded
	}
	l.ready = true
	for _, block := range l.blocks {
		n := block.StartLine - 1
		for line := range strings.SplitSeq(block.Content, "\n") {
			n++
			for run := range strings.FieldsFuncSeq(line, notBase64) {
				if len(run) < minBase64Run {
					continue
				}
				run = urlToStdBase64.Replace(run)
				if len(run)%4 == 1 {
					run = run[:len(run)-1]
				}
				if text, err := base64.RawStdEncoding.DecodeString(run); err == nil {
					l.decoded = append(l.decoded, decodedRun{block.Path, n, string(text)})
				}
			}
		}
	}
	return l.decoded
}

func notBase64(r rune) bool {
	return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9' || r == '+' || r == '/' || r == '-' || r == '_')
}

// Unadded reports whether a value is on a line a hunk removes or leaves
// as it was, and on no line it adds, each placed as a trufflehog value
// is. Text outside a hunk, such as a commit message, and a hunk whose
// counts don't parse count for nothing: what can't be told apart is
// kept. It reads the diff once, at its first call.
func Unadded(diff []byte) func(value string) bool {
	var before, after *locator
	return func(value string) bool {
		if before == nil {
			before, after = &locator{blocks: unaddedBlocks(diff)}, newLocator(diff)
		}
		if file, _ := after.rewritten(value); file != "" {
			return false
		}
		file, _ := before.rewritten(value)
		return file != ""
	}
}

// unaddedBlocks is each run of removed and unchanged lines inside a hunk
// whose counts parsed, as WalkDiff gives the added ones. Their path and
// line say nothing: only whether a value is there counts.
func unaddedBlocks(diff []byte) []AddedBlock {
	var blocks []AddedBlock
	var run []string
	flush := func() {
		if len(run) > 0 {
			blocks = append(blocks, AddedBlock{Path: "-", StartLine: 1, Content: strings.Join(run, "\n")})
			run = run[:0]
		}
	}
	var lines DiffLines
	EachLine(diff, func(line string) {
		inHunk := lines.remOld > 0 || lines.remNew > 0
		kind, _ := lines.Classify(line)
		if !inHunk {
			flush()
			return
		}
		switch kind {
		case LineRemoved:
			run = append(run, line[1:])
		case LineContext:
			if strings.HasPrefix(line, " ") {
				line = line[1:]
			}
			run = append(run, line)
		default:
			flush()
		}
	})
	flush()
	return blocks
}
