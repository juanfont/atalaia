package llm

import (
	"fmt"
	"sort"
	"strconv"
	"strings"

	"github.com/juanfont/atalaia/internal/detector"
)

// tokenChars is the conservative chars-per-token divisor for the budget
// estimate. Prose averages ~4 chars/token, but diffs and source code
// tokenize denser (~2.5-3: punctuation, short identifiers, indentation),
// so a chars/4 estimate UNDER-counts code and let an oversized prompt
// slip past the budget straight into the model's context-length limit
// (a 400). Dividing by 3 over-counts prose slightly and stays at or
// above real code token counts for the budget decision — the safe
// direction (err toward splitting, never toward a too-big prompt).
const tokenChars = 3

// estimateTokens is the cheap budget heuristic used before every LLM
// call to decide single-call vs per-finding batching. Conservative by
// design (see tokenChars).
func estimateTokens(text string) int {
	return (len(text) + tokenChars - 1) / tokenChars
}

const truncMark = "…[truncated]"

// maxMatchChars bounds the raw matched value sent to the model. A real
// credential is short; a multi-kilobyte "match" is a regex hitting a
// minified or generated line — noise that can blow the prompt budget.
const maxMatchChars = 2048

// maxContextLine bounds one line of a finding's context. Minified code
// and embedded images run to megabytes on one line.
const maxContextLine = 4096

// clampStr truncates s to at most maxBytes, appending a marker. Used to
// bound a single oversized field (e.g. a match on a minified line).
func clampStr(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncMark) {
		return s[:maxBytes]
	}
	return s[:maxBytes-len(truncMark)] + truncMark
}

// clampMiddle keeps the head and tail of s and drops the middle, so a
// finding's surrounding context still shows both edges of its window
// even when a single line in the middle is pathologically long.
func clampMiddle(s string, maxBytes int) string {
	if maxBytes <= 0 {
		return ""
	}
	if len(s) <= maxBytes {
		return s
	}
	if maxBytes <= len(truncMark)+2 {
		return s[:maxBytes]
	}
	half := (maxBytes - len(truncMark)) / 2
	return s[:half] + truncMark + s[len(s)-half:]
}

// clampLine bounds a context line to maxContextLine, around match when
// the line holds it, else to its head and tail.
func clampLine(s, match string) string {
	if len(s) <= maxContextLine {
		return s
	}
	i := strings.Index(s, match)
	if match == "" || i < 0 {
		return clampMiddle(s, maxContextLine)
	}
	start := min(max(0, i-max(0, maxContextLine-len(match))/2), len(s)-maxContextLine)
	out := s[start : start+maxContextLine]
	if start > 0 {
		out = truncMark + out
	}
	if start+maxContextLine < len(s) {
		out += truncMark
	}
	return out
}

// fileIndex is the post-image of a unified diff, organized by file
// and new-file line number. Each entry is one line from the new file
// (added or unchanged context), so per-finding context extraction is
// a slice operation on the sorted line list for that file.
type fileIndex map[string]*fileLines

type fileLines struct {
	nums []int          // sorted ascending
	text map[int]string // lineNum -> raw line text (no diff prefix)
}

// buildFileIndex walks the diff once and yields the index used by
// findingContext.
func buildFileIndex(diff []byte) fileIndex {
	idx := fileIndex{}
	var path string
	var newLine int

	add := func(p string, n int, t string) {
		if p == "" || n <= 0 {
			return
		}
		fl, ok := idx[p]
		if !ok {
			fl = &fileLines{text: map[int]string{}}
			idx[p] = fl
		}
		if _, dup := fl.text[n]; !dup {
			fl.nums = append(fl.nums, n)
		}
		fl.text[n] = t
	}

	var lines detector.DiffLines
	detector.EachLine(diff, func(line string) {
		kind, start := lines.Classify(line)
		switch kind {
		case detector.LineFileStart:
			path = ""
			newLine = 0
		case detector.LineNewPath:
			path = parseNewIndexPath(line[4:])
		case detector.LineHunk:
			newLine = start
		case detector.LineAdded:
			add(path, newLine, line[1:])
			newLine++
		case detector.LineContext:
			// prefixed, or blank/no-marker inside an active hunk
			if strings.HasPrefix(line, " ") {
				add(path, newLine, line[1:])
				newLine++
			} else if newLine > 0 {
				add(path, newLine, line)
				newLine++
			}
		}
	})

	for _, fl := range idx {
		sort.Ints(fl.nums)
	}
	return idx
}

// buildFileIndexFromFiles builds a fileIndex directly from full file
// contents (used by /scan/tree, which has no unified diff). Lines are
// indexed 1-based, matching detector line numbers.
func buildFileIndexFromFiles(files []detector.TreeFile) fileIndex {
	idx := make(fileIndex, len(files))
	for _, f := range files {
		if f.Path == "" {
			continue
		}
		text := strings.ReplaceAll(string(f.Content), "\r\n", "\n")
		lines := strings.Split(text, "\n")
		if len(lines) > 0 && lines[len(lines)-1] == "" {
			lines = lines[:len(lines)-1]
		}
		fl := &fileLines{
			nums: make([]int, len(lines)),
			text: make(map[int]string, len(lines)),
		}
		for i, line := range lines {
			ln := i + 1
			fl.nums[i] = ln
			fl.text[ln] = line
		}
		idx[f.Path] = fl
	}
	return idx
}

// findingContext returns the ±n surrounding new-file lines for a
// (file, line), formatted as "<num>: <text>" with the matched line
// highlighted. A line over maxContextLine keeps the part around match.
// Returns "" when the file isn't in the diff.
func findingContext(idx fileIndex, file string, line, n int, match string) string {
	fl, ok := idx[file]
	if !ok {
		return ""
	}
	low, high := line-n, line+n
	var b strings.Builder
	width := digitWidth(high)
	for _, ln := range fl.nums {
		if ln < low {
			continue
		}
		if ln > high {
			break
		}
		marker := " "
		if ln == line {
			marker = ">"
		}
		fmt.Fprintf(&b, "%s %*d: %s\n", marker, width, ln, clampLine(fl.text[ln], match))
	}
	return strings.TrimRight(b.String(), "\n")
}

func digitWidth(n int) int {
	if n < 1 {
		return 1
	}
	w := 0
	for n > 0 {
		w++
		n /= 10
	}
	return w
}

// fitsSingleCall returns true when the whole diff plus a render of all
// findings comfortably fits the input budget (InputTokens - OutputTokens).
// A small safety margin guards against tokenizer drift. An unset /
// non-positive InputTokens is treated as "no budget configured" and
// resolves to single-call mode.
func fitsSingleCall(diff []byte, findings []detector.DedupedFinding, inputBudget, outputBudget int) bool {
	if inputBudget <= 0 {
		return true
	}
	const renderPerFinding = 200 // rough per-finding header overhead in chars
	overhead := 0
	for _, f := range findings {
		overhead += len(f.Match) + len(f.File) + renderPerFinding
	}
	estimate := estimateTokens(string(diff)) + estimateTokens(strings.Repeat(" ", overhead))
	budget := inputBudget - outputBudget
	if budget <= 0 {
		return false
	}
	// 90% of the budget — leave room for the system prompt and tokenizer slack.
	return estimate <= (budget*9)/10
}

// packBatches groups findings into chunks whose rendered per-finding
// blocks (each carrying its surrounding context) fit within the input
// budget. Each batch is processed in its own LLM call.
func packBatches(findings []detector.DedupedFinding, idx fileIndex, contextLines, inputBudget, outputBudget int) [][]PromptFinding {
	budget := inputBudget - outputBudget
	if budget <= 0 {
		budget = inputBudget
	}
	// reserve some headroom for the system prompt and tokenizer slack
	effective := (budget * 9) / 10

	var batches [][]PromptFinding
	var current []PromptFinding
	currentTokens := 0
	for _, f := range findings {
		ctx := findingContext(idx, f.File, f.Line, contextLines, f.Match)
		pf := PromptFinding{
			ID:         f.ID,
			File:       f.File,
			Line:       f.Line,
			Match:      f.Match,
			Detections: f.Detections,
			Context:    ctx,
		}
		// Guarantee no single finding can, on its own, exceed a call's
		// budget — clamp its match and context to fit. Without this an
		// isolated finding inside a minified/generated line produces a
		// prompt over the model's context limit (a 400), not a verdict.
		pf = clampFindingToBudget(pf, effective)
		ft := estimateTokens(promptFindingApproxBody(pf))
		// If this single finding alone exceeds the per-call effective
		// budget, send it in its own batch — better degraded than
		// failed. When effective <= 0 (no token budget configured), keep
		// packing into one batch and let capFindingsPerBatch split by count.
		if effective > 0 && len(current) > 0 && currentTokens+ft > effective {
			batches = append(batches, current)
			current = nil
			currentTokens = 0
		}
		current = append(current, pf)
		currentTokens += ft
	}
	if len(current) > 0 {
		batches = append(batches, current)
	}
	return batches
}

// clampFindingToBudget shrinks a finding so its rendered body fits
// maxTokens: the match is bounded first (a giant match is noise), then
// the surrounding context is clamped to whatever budget remains. A
// single finding can thus never, on its own, exceed a call's budget —
// degraded context beats a 400 from the model.
func clampFindingToBudget(pf PromptFinding, maxTokens int) PromptFinding {
	if maxTokens <= 0 {
		return pf
	}
	pf.Match = clampStr(pf.Match, maxMatchChars)
	if estimateTokens(promptFindingApproxBody(pf)) <= maxTokens {
		return pf
	}
	// Keep everything but the context, then give the context whatever
	// char budget remains.
	bare := pf
	bare.Context = ""
	remaining := maxTokens*tokenChars - len(promptFindingApproxBody(bare))
	pf.Context = clampMiddle(pf.Context, remaining)
	return pf
}

// promptFindingApproxBody is the rough text we'll render for one
// finding in per-finding mode. Used only for the token estimate.
func promptFindingApproxBody(pf PromptFinding) string {
	var b strings.Builder
	b.WriteString("finding_id=")
	b.WriteString(pf.ID)
	b.WriteString(" file=")
	b.WriteString(pf.File)
	b.WriteString(" line=")
	b.WriteString(strconv.Itoa(pf.Line))
	b.WriteString("\nmatch: ")
	b.WriteString(pf.Match)
	b.WriteByte('\n')
	b.WriteString(pf.Context)
	b.WriteByte('\n')
	return b.String()
}

// parseNewIndexPath mirrors detector.parseNewPath; duplicated here so
// the llm package owns its diff walker without depending on detector
// internals beyond the DedupedFinding shape.
func parseNewIndexPath(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "/dev/null" {
		return ""
	}
	if strings.HasPrefix(raw, "b/") {
		return raw[2:]
	}
	return raw
}

func parseHunkNewStartLocal(line string) int {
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
