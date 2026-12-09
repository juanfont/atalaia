package sweeps

import (
	"context"
	"errors"
	"sort"
	"strings"
	"time"

	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/history"
)

// Located is a position in one commit's new files.
type Located struct {
	Commit history.Commit
	File   string
	Line   int
}

// Value is one distinct secret value across history. FirstFlag is the
// first place a detector flagged it; Introduced is the first commit in
// walk order whose added lines contain it.
type Value struct {
	Match       string
	Detections  []detector.Detection
	AnyVerified bool
	FirstFlag   Located
	Introduced  Located
}

// UnscannedCommit is a commit a detector, or the history reader, could
// not scan. Detector "history" means the commit could not be diffed.
type UnscannedCommit struct {
	Commit   string
	Detector string
}

type DetectStats struct {
	CommitsWalked  int
	CommitsSkipped int
	Batches        int
	// Unlocated counts findings that could not be tied to an added line
	// of a commit in their batch, and were dropped.
	Unlocated      int
	Unscanned      []UnscannedCommit
	DetectorErrors map[string]int
}

type DetectConfig struct {
	BatchBytes         int
	MaxCommitDiffBytes int
	Timeout            time.Duration
	// SearchBytes caps a commit's diff in the introducing-commit search,
	// which also reads commits skipped for detection. Default 64 MiB.
	SearchBytes int
	// Progress, when set, is told commits walked so far and values
	// found so far after each batch.
	Progress func(done, total, findings int)
}

const defaultSearchBytes = 64 << 20

type batchCommit struct {
	pos  int
	diff []byte
}

// Detect runs dets over every commit's diff in batches and returns one
// Value per distinct match, in order of first flag.
func Detect(ctx context.Context, repo *history.Repo, commits []history.Commit, dets []detector.Detector, cfg DetectConfig) ([]*Value, DetectStats, error) {
	st := DetectStats{DetectorErrors: map[string]int{}}
	pos := make(map[string]int, len(commits))
	for i, c := range commits {
		pos[c.Hash.String()] = i
	}
	sem := make(chan struct{}, 1)
	values := map[string]*Value{}
	var order []*Value

	var batch []batchCommit
	size := 0
	flush := func() error {
		if len(batch) == 0 {
			return nil
		}
		st.Batches++
		found, err := scanBatch(ctx, repo, commits, pos, batch, dets, sem, cfg, &st)
		if err != nil {
			return err
		}
		for _, f := range found {
			if _, ok := values[f.Match]; ok {
				continue
			}
			c := commits[f.pos]
			v := &Value{Match: f.Match, Detections: f.Detections, AnyVerified: f.AnyVerified,
				FirstFlag: Located{Commit: c, File: f.File, Line: f.Line}}
			values[f.Match] = v
			order = append(order, v)
		}
		batch, size = batch[:0], 0
		if cfg.Progress != nil {
			cfg.Progress(st.CommitsWalked, len(commits), len(order))
		}
		return nil
	}
	for i, c := range commits {
		if err := ctx.Err(); err != nil {
			return nil, st, err
		}
		st.CommitsWalked++
		d, skipped, err := repo.Diff(c, cfg.MaxCommitDiffBytes)
		switch {
		case errors.Is(err, history.ErrUndiffable):
			st.Unscanned = append(st.Unscanned, UnscannedCommit{Commit: c.Hash.String(), Detector: "history"})
			continue
		case err != nil:
			return nil, st, err
		case skipped:
			st.CommitsSkipped++
			continue
		case len(d) == 0:
			continue
		}
		if size > 0 && size+len(d) > cfg.BatchBytes {
			if err := flush(); err != nil {
				return nil, st, err
			}
		}
		batch = append(batch, batchCommit{pos: i, diff: d})
		size += len(d)
	}
	if err := flush(); err != nil {
		return nil, st, err
	}
	if cfg.Progress != nil {
		cfg.Progress(st.CommitsWalked, len(commits), len(order))
	}
	if err := findIntroduced(ctx, repo, commits, pos, order, cfg); err != nil {
		return nil, st, err
	}
	return order, st, nil
}

// flagged is one de-duplicated finding tied to a commit position.
type flagged struct {
	detector.DedupedFinding
	pos int
}

func scanBatch(ctx context.Context, repo *history.Repo, commits []history.Commit, posOf map[string]int, batch []batchCommit, dets []detector.Detector, sem chan struct{}, cfg DetectConfig, st *DetectStats) ([]flagged, error) {
	var data []byte
	inBatch := map[int]bool{}
	for _, b := range batch {
		data = append(data, b.diff...)
		inBatch[b.pos] = true
	}
	findings, errs := detector.Run(ctx, data, dets, sem, cfg.Timeout)
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	for name := range errs {
		st.DetectorErrors[name]++
		det := byName(dets, name)
		for _, b := range batch {
			f, e := detector.Run(ctx, b.diff, []detector.Detector{det}, sem, cfg.Timeout)
			if err := ctx.Err(); err != nil {
				return nil, err
			}
			if e[name] != nil {
				st.Unscanned = append(st.Unscanned, UnscannedCommit{Commit: commits[b.pos].Hash.String(), Detector: name})
				continue
			}
			findings = append(findings, f...)
		}
	}

	// Tie each finding to a commit and an added line read from the
	// structured diff; diff text alone is not trusted for that.
	adds := map[int]map[string][]history.Block{}
	addsFor := func(p int) (map[string][]history.Block, error) {
		if a, ok := adds[p]; ok {
			return a, nil
		}
		fa, _, err := repo.Added(commits[p], cfg.MaxCommitDiffBytes)
		if err != nil && !errors.Is(err, history.ErrUndiffable) {
			return nil, err
		}
		m := map[string][]history.Block{}
		for _, f := range fa {
			m[f.Path] = append(m[f.Path], f.Blocks...)
		}
		adds[p] = m
		return m, nil
	}
	byCommit := map[int][]detector.Finding{}
	for _, f := range findings {
		match := strings.TrimRight(f.Match, "\n")
		p, path, line, ok := -1, "", 0, false
		if sha, fpath, split := history.SplitPath(f.File); split {
			if pp, known := posOf[sha]; known && inBatch[pp] {
				a, err := addsFor(pp)
				if err != nil {
					return nil, err
				}
				if line, ok = lineOf(a[fpath], match, f.Line); ok {
					p, path = pp, fpath
				}
			}
		}
		if !ok {
			// The detector's path or line doesn't hold the value: take
			// the first commit of the batch, in walk order, whose
			// added lines do. A value no commit of the batch added was
			// in context or removed lines, and is not this batch's.
			for _, b := range batch {
				a, err := addsFor(b.pos)
				if err != nil {
					return nil, err
				}
				for _, fp := range sortedPaths(a) {
					if l, found := lineOf(a[fp], match, 0); found {
						p, path, line, ok = b.pos, fp, l, true
						break
					}
				}
				if ok {
					break
				}
			}
		}
		if !ok {
			st.Unlocated++
			continue
		}
		f.File, f.Line, f.Match = path, line, match
		byCommit[p] = append(byCommit[p], f)
	}
	var out []flagged
	for p, fs := range byCommit {
		for _, d := range mergeContained(detector.Dedup(fs)) {
			out = append(out, flagged{DedupedFinding: d, pos: p})
		}
	}
	sort.Slice(out, func(i, j int) bool {
		a, b := out[i], out[j]
		if a.pos != b.pos {
			return a.pos < b.pos
		}
		if a.File != b.File {
			return a.File < b.File
		}
		if a.Line != b.Line {
			return a.Line < b.Line
		}
		return a.Match < b.Match
	})
	return out, nil
}

func sortedPaths(m map[string][]history.Block) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

func byName(dets []detector.Detector, name string) detector.Detector {
	for _, d := range dets {
		if d.Name() == name {
			return d
		}
	}
	return nil
}

// lineOf returns the new-file line where match starts in blocks,
// preferring the detector's own line when the match is really there.
func lineOf(blocks []history.Block, match string, want int) (int, bool) {
	first, found := 0, false
	for _, b := range blocks {
		off := 0
		for {
			i := strings.Index(b.Content[off:], match)
			if i < 0 {
				break
			}
			line := b.StartLine + strings.Count(b.Content[:off+i], "\n")
			if line == want {
				return line, true
			}
			if !found {
				first, found = line, true
			}
			off += i + 1
			if off >= len(b.Content) {
				break
			}
		}
	}
	return first, found
}

// mergeContained folds a finding into another on the same file and line
// whose match contains it: one secret reported as a whole URL by one
// detector and as its password by another.
func mergeContained(ds []detector.DedupedFinding) []detector.DedupedFinding {
	sort.SliceStable(ds, func(i, j int) bool { return len(ds[i].Match) > len(ds[j].Match) })
	var out []detector.DedupedFinding
	for _, d := range ds {
		merged := false
		for i := range out {
			o := &out[i]
			if o.File == d.File && o.Line == d.Line && strings.Contains(o.Match, d.Match) {
				o.Detections = append(o.Detections, d.Detections...)
				o.AnyVerified = o.AnyVerified || d.AnyVerified
				merged = true
				break
			}
		}
		if !merged {
			out = append(out, d)
		}
	}
	return out
}

// findIntroduced sets each value's Introduced: the first commit in walk
// order, up to its first flag, whose added lines contain it. Commits
// skipped for detection are searched too.
func findIntroduced(ctx context.Context, repo *history.Repo, commits []history.Commit, posOf map[string]int, values []*Value, cfg DetectConfig) error {
	limit := cfg.SearchBytes
	if limit <= 0 {
		limit = defaultSearchBytes
	}
	last := -1
	byMatch := map[string]*Value{}
	var all []string
	for _, v := range values {
		v.Introduced = v.FirstFlag
		byMatch[v.Match] = v
		all = append(all, v.Match)
		if p := posOf[v.FirstFlag.Commit.Hash.String()]; p > last {
			last = p
		}
	}
	m := newMatcher(all)
	for i := 0; i <= last && !m.empty(); i++ {
		if err := ctx.Err(); err != nil {
			return err
		}
		adds, skipped, err := repo.Added(commits[i], limit)
		if errors.Is(err, history.ErrUndiffable) || skipped {
			continue
		}
		if err != nil {
			return err
		}
		var hits []string
		for _, f := range adds {
			for _, b := range f.Blocks {
				m.find(b.Content, func(val string, off int) {
					v := byMatch[val]
					if posOf[v.FirstFlag.Commit.Hash.String()] < i {
						return
					}
					v.Introduced = Located{Commit: commits[i], File: f.Path, Line: b.StartLine + strings.Count(b.Content[:off], "\n")}
					hits = append(hits, val)
				})
				for _, h := range hits {
					m.remove(h)
				}
				hits = hits[:0]
			}
		}
	}
	return nil
}
