package detector

import (
	"bytes"
	"strconv"
	"strings"
)

// AddedBlock is a contiguous run of '+' lines from a single hunk, with
// the post-image line number of the first added line. Detectors that
// operate on raw text (gitleaks) consume blocks rather than the raw
// diff so that finding line numbers map back to the new file directly.
type AddedBlock struct {
	Path      string
	StartLine int
	Content   string
}

// EachLine calls fn with each line of text, as bufio.ScanLines splits
// them but of any length. A scanner stops at a line over its buffer, and
// what follows in the diff would be silently left out.
func EachLine(text []byte, fn func(line string)) {
	for len(text) > 0 {
		line, rest, _ := bytes.Cut(text, []byte{'\n'})
		fn(string(bytes.TrimSuffix(line, []byte{'\r'})))
		text = rest
	}
}

// WalkDiff parses a unified diff and returns one AddedBlock per
// contiguous run of '+' lines. Context lines, removals, hunk headers,
// and file boundaries all flush the current block. Blocks for files
// deleted to /dev/null are dropped.
func WalkDiff(diff []byte) []AddedBlock {
	var (
		blocks     []AddedBlock
		path       string
		newLine    int
		blockBuf   []string
		blockStart int
	)

	flush := func() {
		if len(blockBuf) == 0 || path == "" {
			blockBuf = blockBuf[:0]
			return
		}
		blocks = append(blocks, AddedBlock{
			Path:      path,
			StartLine: blockStart,
			Content:   strings.Join(blockBuf, "\n"),
		})
		blockBuf = blockBuf[:0]
	}

	var lines DiffLines
	EachLine(diff, func(line string) {
		kind, start := lines.Classify(line)
		switch kind {
		case LineFileStart:
			flush()
			path = ""
			newLine = 0
		case LineNewPath:
			flush()
			path = parseNewPath(line[4:])
		case LineOldPath, LineMarker:
		case LineHunk:
			flush()
			newLine = start
		case LineAdded:
			if len(blockBuf) == 0 {
				blockStart = newLine
			}
			blockBuf = append(blockBuf, line[1:])
			newLine++
		case LineRemoved:
			// removed line; new-file line counter does not advance
		case LineContext:
			// Real git diffs prefix context with " ", but many
			// transports drop it on blank lines: an unprefixed line
			// inside a hunk is context too.
			flush()
			if newLine > 0 {
				newLine++
			}
		}
	})
	flush()
	return blocks
}

// parseNewPath strips the b/ prefix from a "+++ b/path" line. Returns
// "" for /dev/null (file deletion).
func parseNewPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(raw, "b/") {
		return raw[2:]
	}
	return raw
}

// LocateInDiff finds the first occurrence of needle inside an added
// line of the diff and returns the post-image file and line number.
// Used by adapters whose upstream tool does not preserve source
// positions (notably `trufflehog stdin`).
func LocateInDiff(diff []byte, needle string) (string, int) {
	return locateInDiff(diff, needle)
}

func locateInDiff(diff []byte, needle string) (string, int) {
	return newLocator(diff).line(needle)
}

// parseHunkNewStart pulls the new-file starting line from a unified-diff
// hunk header "@@ -o,oc +n,nc @@". Returns 0 on malformed input; callers
// emit blocks only when a path is known, so a 0 here flushes harmlessly.
func parseHunkNewStart(line string) int {
	plus := strings.Index(line, "+")
	if plus < 0 {
		return 0
	}
	rest := line[plus+1:]
	end := strings.IndexAny(rest, ", ")
	if end < 0 {
		return 0
	}
	n, err := strconv.Atoi(rest[:end])
	if err != nil {
		return 0
	}
	return n
}
