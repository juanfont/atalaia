package detector

import (
	"strconv"
	"strings"
)

// LineKind classifies one line of a unified diff.
type LineKind int

const (
	LineFileStart LineKind = iota // "diff --git ..."
	LineNewPath                   // "+++ b/path"
	LineOldPath                   // "--- a/path"
	LineHunk                      // "@@ -o,oc +n,nc @@"
	LineAdded                     // "+..."
	LineRemoved                   // "-..."
	LineContext                   // " ..." or an unprefixed line
	LineMarker                    // "\ No newline at end of file"
)

// DiffLines classifies diff lines in order. Inside a hunk that still
// has lines to read per its header counts, a line starting "+++ " or
// "--- " is content, not a header: a file line "++ b/x" is written
// "+++ b/x" in a diff, and must not reassign later lines to x. Hunks
// without parseable counts fall back to prefix-only classification.
type DiffLines struct {
	remOld, remNew int
}

// Classify returns the kind of line. For LineHunk, NewStart is set.
func (d *DiffLines) Classify(line string) (kind LineKind, newStart int) {
	if strings.HasPrefix(line, "diff --git ") {
		d.remOld, d.remNew = 0, 0
		return LineFileStart, 0
	}
	if d.remOld > 0 || d.remNew > 0 {
		switch {
		case strings.HasPrefix(line, "\\ "):
			return LineMarker, 0
		case strings.HasPrefix(line, "+") && d.remNew > 0:
			d.remNew--
			return LineAdded, 0
		case strings.HasPrefix(line, "-") && d.remOld > 0:
			d.remOld--
			return LineRemoved, 0
		case strings.HasPrefix(line, " ") || line == "" ||
			!strings.HasPrefix(line, "+") && !strings.HasPrefix(line, "-") && !strings.HasPrefix(line, "@@"):
			if d.remOld > 0 {
				d.remOld--
			}
			if d.remNew > 0 {
				d.remNew--
			}
			return LineContext, 0
		}
		// A line the counts can't hold: the hunk is over.
		d.remOld, d.remNew = 0, 0
	}
	switch {
	case strings.HasPrefix(line, "+++ "):
		return LineNewPath, 0
	case strings.HasPrefix(line, "--- "):
		return LineOldPath, 0
	case strings.HasPrefix(line, "@@"):
		start, oc, nc, ok := parseHunkHeader(line)
		if ok {
			d.remOld, d.remNew = oc, nc
		}
		return LineHunk, start
	case strings.HasPrefix(line, "\\ "):
		return LineMarker, 0
	case strings.HasPrefix(line, "+"):
		return LineAdded, 0
	case strings.HasPrefix(line, "-"):
		return LineRemoved, 0
	}
	return LineContext, 0
}

// parseHunkHeader reads "@@ -o[,oc] +n[,nc] @@". A missing count is 1.
// newStart is 0 and ok false when the header is malformed.
func parseHunkHeader(line string) (newStart, oldCount, newCount int, ok bool) {
	fields := strings.Fields(line)
	if len(fields) < 3 || fields[0] != "@@" {
		return parseHunkNewStart(line), 0, 0, false
	}
	_, oc, ok1 := hunkRange(fields[1], '-')
	ns, nc, ok2 := hunkRange(fields[2], '+')
	if !ok1 || !ok2 {
		return parseHunkNewStart(line), 0, 0, false
	}
	return ns, oc, nc, true
}

func hunkRange(f string, sign byte) (start, count int, ok bool) {
	if len(f) < 2 || f[0] != sign {
		return 0, 0, false
	}
	s, c, hasCount := strings.Cut(f[1:], ",")
	start, err := strconv.Atoi(s)
	if err != nil || start < 0 {
		return 0, 0, false
	}
	count = 1
	if hasCount {
		if count, err = strconv.Atoi(c); err != nil || count < 0 {
			return 0, 0, false
		}
	}
	return start, count, true
}
