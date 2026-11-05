package llm

import (
	"fmt"
	"strings"
	"unicode/utf8"

	"github.com/juanfont/atalaia/internal/detector"
)

// deepWindowHeader prefixes each block with its file so the model can
// name what it is reading. Line numbers are deliberately absent: the
// model never supplies a location, grounding derives it from the diff.
const deepWindowHeader = "=== "

// minDeepWindowTokens floors the per-window budget. A budget smaller
// than this packs one line per call and burns the window cap on
// nothing.
const minDeepWindowTokens = 256

// buildDeepWindows renders the diff's added lines into budget-sized
// windows for the deep read.
//
// Only added lines are scanned. Context and removed lines are dropped:
// a secret that appears only in a removed line was committed in an
// earlier push and belongs to a history scan, not this one. Dropping
// them is also what makes the deep read affordable, since the
// added-line set is a fraction of a typical diff.
//
// budgetTokens is the size of ONE window, not the model's context
// limit: recall degrades as the window grows, so the deep read uses a
// deliberately small window (llm.deep_scan.window_tokens).
//
// Windows are capped at maxWindows (0 means uncapped). When blocks
// remain past the cap, truncated is true and the caller reports
// incomplete coverage rather than a clean scan.
func buildDeepWindows(diff []byte, budgetTokens, maxWindows int) ([]string, bool) {
	budget := budgetTokens
	if budget < minDeepWindowTokens {
		budget = minDeepWindowTokens
	}

	var (
		windows []string
		cur     strings.Builder
		curTok  int
		curPath string
	)
	flush := func() {
		if cur.Len() > 0 {
			windows = append(windows, cur.String())
			cur.Reset()
			curTok = 0
		}
	}

	for _, block := range detector.WalkDiff(diff) {
		// One file per window. Measured: when a window holds two files
		// and the first carries anything credential-shaped, the model
		// reports that and stops, and the second file's secret is never
		// mentioned. The same secret alone in a window is found every
		// time (20/20 vs ~95% sharing). Packing files together trades
		// recall for a few saved calls, and calls are cheap.
		if block.Path != curPath {
			flush()
			curPath = block.Path
		}
		for _, chunk := range splitBlock(block, budget) {
			t := estimateTokens(chunk)
			if curTok > 0 && curTok+t > budget {
				flush()
			}
			cur.WriteString(chunk)
			curTok += t
		}
	}
	flush()

	if maxWindows > 0 && len(windows) > maxWindows {
		return windows[:maxWindows], true
	}
	return windows, false
}

// splitBlock renders one AddedBlock as header plus body, splitting it
// by lines when the block alone exceeds one window's budget. Every
// piece repeats the header so no window is anonymous.
func splitBlock(block detector.AddedBlock, budget int) []string {
	block.Content = elideBlobs(block.Content)
	header := deepWindowHeader + block.Path + "\n"
	whole := header + block.Content + "\n"
	if estimateTokens(whole) <= budget {
		return []string{whole}
	}

	var (
		out  []string
		cur  strings.Builder
		head = estimateTokens(header)
	)
	cur.WriteString(header)
	tok := head

	for _, line := range strings.Split(block.Content, "\n") {
		lt := estimateTokens(line) + 1
		if tok > head && tok+lt > budget {
			out = append(out, cur.String())
			cur.Reset()
			cur.WriteString(header)
			tok = head
		}
		if head+lt > budget {
			// One line larger than a whole window: a notebook output
			// cell or a minified bundle. Cut it into window-sized
			// pieces, each a window of its own.
			for _, piece := range splitLongLine(line, (budget-head-1)*tokenChars, longLineOverlap) {
				out = append(out, header+piece+"\n")
			}
			continue
		}
		cur.WriteString(line)
		cur.WriteString("\n")
		tok += lt
	}
	if tok > head {
		out = append(out, cur.String())
	}
	return out
}

// longLineOverlap is how many bytes consecutive pieces of a cut line
// share. A credential shorter than this that straddles a cut appears
// whole in the next piece.
const longLineOverlap = 256

// splitLongLine cuts line into pieces of at most size bytes, each
// starting overlap bytes before the previous one ended. Cuts land on
// rune boundaries.
func splitLongLine(line string, size, overlap int) []string {
	if size <= overlap {
		size = overlap * 2
	}
	var out []string
	for start := 0; start < len(line); {
		end := start + size
		if end >= len(line) {
			out = append(out, line[start:])
			break
		}
		cut := end
		for cut > start && !utf8.RuneStart(line[cut]) {
			cut--
		}
		if cut > start {
			end = cut
		}
		// Invalid UTF-8 can hold no rune start in a whole piece; the
		// raw byte cut stands then, so every piece makes progress.
		out = append(out, line[start:end])
		next := end - overlap
		for next > start && !utf8.RuneStart(line[next]) {
			next--
		}
		if next <= start {
			next = end
		}
		start = next
	}
	return out
}

// minBlobBytes is the shortest base64 run elided from deep windows. No
// credential comes near it: a 4096-bit private key encodes to about
// 4.5 KB. Runs this long are embedded binaries such as notebook images.
const minBlobBytes = 16 << 10

// elideBlobs replaces long base64 runs with a marker. It applies to the
// deep read's windows only: detectors still scan the full diff, and
// grounding locates values in the original. The model reads nothing
// in an encoded image, and each window of one is a full LLM call.
func elideBlobs(content string) string {
	if len(content) < minBlobBytes {
		return content
	}
	var b strings.Builder
	run := 0
	for i := 0; i <= len(content); i++ {
		if i < len(content) && isBase64Byte(content[i]) {
			run++
			continue
		}
		if run >= minBlobBytes {
			fmt.Fprintf(&b, "[%d bytes of base64 data omitted]", run)
		} else {
			b.WriteString(content[i-run : i])
		}
		run = 0
		if i < len(content) {
			b.WriteByte(content[i])
		}
	}
	return b.String()
}

func isBase64Byte(c byte) bool {
	return (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
		c == '+' || c == '/' || c == '=' || c == '_' || c == '-'
}
