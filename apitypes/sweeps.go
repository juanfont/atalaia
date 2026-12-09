package apitypes

import "time"

// SweepVerdict is one secret found in a repository's history: the
// /check Verdict fields, at the commit that introduced the value.
type SweepVerdict struct {
	Verdict
	// Commit is the full SHA of the commit that introduced the value.
	Commit string `json:"commit"`
	// CommittedAt is that commit's committer time.
	CommittedAt time.Time `json:"committed_at"`
	// InHead is true when the value is in the bundle's HEAD tree, false
	// when it is only in history, absent when unknown (no HEAD in the
	// bundle, or HEAD files too large to search).
	InHead *bool `json:"in_head,omitempty"`
}

type SweepProgress struct {
	CommitsTotal int `json:"commits_total"`
	CommitsDone  int `json:"commits_done"`
	Findings     int `json:"findings"`
}

// SweepUnscanned is a commit a detector, or the history reader
// ("history"), could not scan.
type SweepUnscanned struct {
	Commit   string `json:"commit"`
	Detector string `json:"detector"`
}

type SweepStats struct {
	CommitsWalked  int              `json:"commits_walked"`
	CommitsSkipped int              `json:"commits_skipped"`
	Merges         int              `json:"merges"`
	RefsUsed       int              `json:"refs_used"`
	RefsSkipped    int              `json:"refs_skipped"`
	Unscanned      []SweepUnscanned `json:"unscanned_commits,omitempty"`
	Unlocated      int              `json:"unlocated"`
	DetectorErrors map[string]int   `json:"detector_errors,omitempty"`
	Findings       int              `json:"findings"`
	Reviewed       int              `json:"reviewed"`
	Unreviewed     int              `json:"unreviewed"`
	LLMCalls       int              `json:"llm_calls"`
	LLMMillis      int64            `json:"llm_ms"`
	Truncated      bool             `json:"truncated"`
	HeadMissing    bool             `json:"head_missing,omitempty"`
	HeadIncomplete bool             `json:"head_incomplete,omitempty"`
}

// SweepResponse is the state of one sweep job. Verdicts and Stats are
// set once Status is "done"; Stats also on "failed".
type SweepResponse struct {
	SweepID  string         `json:"sweep_id"`
	Status   string         `json:"status"`
	Error    string         `json:"error,omitempty"`
	Progress SweepProgress  `json:"progress"`
	Verdicts []SweepVerdict `json:"verdicts,omitempty"`
	Stats    *SweepStats    `json:"stats,omitempty"`
}
