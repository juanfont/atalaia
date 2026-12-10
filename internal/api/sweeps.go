package api

import (
	"errors"
	"io"
	"mime"
	"net/http"
	"time"

	"github.com/gorilla/mux"
	"github.com/juanfont/atalaia/apitypes"
	"github.com/juanfont/atalaia/internal/fingerprint"
	"github.com/juanfont/atalaia/internal/history"
	"github.com/juanfont/atalaia/internal/redact"
	"github.com/juanfont/atalaia/internal/sweeps"
)

// uploadIdle is how long an upload may send nothing before it is cut:
// a stalled upload holds a queue slot.
var uploadIdle = 2 * time.Minute

// idleReader pushes the read deadline uploadIdle past every read that
// made progress, never past until.
type idleReader struct {
	r     io.Reader
	rc    *http.ResponseController
	until time.Time
}

func (b *idleReader) extend() {
	d := time.Now().Add(uploadIdle)
	if d.After(b.until) {
		d = b.until
	}
	_ = b.rc.SetReadDeadline(d)
}

func (b *idleReader) Read(p []byte) (int, error) {
	n, err := b.r.Read(p)
	if n > 0 {
		b.extend()
	}
	return n, err
}

// BundleContentType is the only body type POST /sweeps accepts.
const BundleContentType = "application/x-git-bundle"

// requireSweeps refuses clients without the sweeps capability. It runs
// inside bearerAuth, so the client is known. With no credentials
// configured at all, nobody may sweep.
func requireSweeps(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		if !clientFrom(r.Context()).sweeps {
			writeError(w, http.StatusForbidden, "this client may not use /sweeps")
			return
		}
		next(w, r)
	}
}

func (a *App) SubmitSweep(w http.ResponseWriter, r *http.Request) {
	if mt, _, err := mime.ParseMediaType(r.Header.Get("Content-Type")); err != nil || mt != BundleContentType {
		writeError(w, http.StatusUnsupportedMediaType, "send the bundle with Content-Type: "+BundleContentType)
		return
	}
	// server.read_timeout and write_timeout are sized for diffs; a
	// bundle can take minutes. Missing deadline support only means the
	// server-wide limits stay in force.
	rc := http.NewResponseController(w)
	until := time.Now().Add(a.config.Server.Sweeps.UploadTimeout)
	_ = rc.SetWriteDeadline(until.Add(time.Minute))
	body := &idleReader{r: r.Body, rc: rc, until: until}
	body.extend()
	caller := clientFrom(r.Context())
	v, err := a.sweeps.Submit(caller.name, body)
	switch {
	case err == nil:
		writeJSON(w, http.StatusAccepted, apitypes.SweepResponse{SweepID: v.ID, Status: string(v.Status)})
	case errors.Is(err, sweeps.ErrTooLarge):
		writeError(w, http.StatusRequestEntityTooLarge, err.Error())
	case errors.Is(err, history.ErrNotBundle), errors.Is(err, history.ErrPartialBundle):
		writeError(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, sweeps.ErrQueueFull), errors.Is(err, sweeps.ErrNoSpace):
		w.Header().Set("Retry-After", "60")
		writeError(w, http.StatusServiceUnavailable, err.Error())
	default:
		a.logger.Error().Err(err).Str("client", caller.name).Msg("sweep upload failed")
		writeError(w, http.StatusInternalServerError, "could not store the bundle")
	}
}

func (a *App) GetSweep(w http.ResponseWriter, r *http.Request) {
	caller := clientFrom(r.Context())
	v, ok := a.sweeps.Get(caller.name, mux.Vars(r)["id"])
	if !ok {
		writeError(w, http.StatusNotFound, "no such sweep")
		return
	}
	writeJSON(w, http.StatusOK, a.sweepResponse(v, caller.fingerprints))
}

func (a *App) DeleteSweep(w http.ResponseWriter, r *http.Request) {
	if !a.sweeps.Delete(clientFrom(r.Context()).name, mux.Vars(r)["id"]) {
		writeError(w, http.StatusNotFound, "no such sweep")
		return
	}
	w.WriteHeader(http.StatusNoContent)
}

func (a *App) sweepResponse(v sweeps.JobView, withFingerprints bool) apitypes.SweepResponse {
	out := apitypes.SweepResponse{
		SweepID: v.ID, Status: string(v.Status), Error: v.Err,
		Progress: apitypes.SweepProgress{CommitsTotal: v.Total, CommitsDone: v.Done, Findings: v.Findings},
	}
	if v.Status != sweeps.StatusDone && v.Status != sweeps.StatusFailed {
		return out
	}
	out.Stats = sweepStats(v.Stats)
	if v.Status != sweeps.StatusDone {
		return out
	}
	out.Verdicts = make([]apitypes.SweepVerdict, 0, len(v.Results))
	for _, f := range v.Results {
		val := f.Value
		fp := ""
		if withFingerprints {
			fp = fingerprint.Of(a.config.Fingerprint.Key, a.config.Fingerprint.Version, val.Match)
		}
		out.Verdicts = append(out.Verdicts, apitypes.SweepVerdict{
			Verdict: apitypes.Verdict{
				ID:           f.ID,
				File:         val.Introduced.File,
				Line:         val.Introduced.Line,
				MatchPreview: redact.Preview(val.Match),
				Verdict:      f.Verdict,
				Confidence:   f.Confidence,
				Reason:       redact.Scrub(f.Reason, val.Match),
				Detections:   convertDetections(val.Detections),
				Fingerprint:  fp,
			},
			Commit:      val.Introduced.Commit.Hash.String(),
			CommittedAt: val.Introduced.Commit.When.UTC(),
			InHead:      f.InHead,
		})
	}
	return out
}

func sweepStats(s sweeps.Stats) *apitypes.SweepStats {
	out := &apitypes.SweepStats{
		CommitsWalked: s.CommitsWalked, CommitsSkipped: s.CommitsSkipped, Merges: s.Merges,
		RefsUsed: s.RefsUsed, RefsSkipped: s.RefsSkipped, Unlocated: s.Unlocated,
		Findings: s.Findings, Reviewed: s.Reviewed, Unreviewed: s.Unreviewed,
		LLMCalls: s.LLMCalls, LLMMillis: s.LLMTime.Milliseconds(), Truncated: s.Truncated,
		HeadMissing: s.HeadMissing, HeadIncomplete: s.HeadIncomplete,
	}
	if len(s.DetectorErrors) > 0 {
		out.DetectorErrors = s.DetectorErrors
	}
	for _, u := range s.Unscanned {
		out.Unscanned = append(out.Unscanned, apitypes.SweepUnscanned{Commit: u.Commit, Detector: u.Detector})
	}
	return out
}
