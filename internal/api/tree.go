package api

import (
	"errors"
	"fmt"
	"io"
	"mime"
	"mime/multipart"
	"net/http"
	"strconv"
	"time"

	"github.com/juanfont/atalaia/apitypes"
	"github.com/juanfont/atalaia/internal/audit"
	"github.com/juanfont/atalaia/internal/detector"
	"github.com/juanfont/atalaia/internal/fingerprint"
	"github.com/juanfont/atalaia/internal/llm"
	"github.com/juanfont/atalaia/internal/metrics"
	"github.com/juanfont/atalaia/internal/tree"
)

// ScanTree handles POST /scan/tree: accepts a multipart/form-data upload
// of repository files, materializes them into a per-request RAM-backed
// tmpfs directory, runs every detector in its native file/directory mode,
// adjudicates findings at lower LLM queue priority than /check, and
// returns the same response shape as /check (without discoveries).
func (a *App) ScanTree(w http.ResponseWriter, r *http.Request) {
	start := time.Now()
	reqID := requestID(r)
	caller := clientFrom(r.Context())
	w.Header().Set("X-Request-ID", reqID)

	if a.treeSem != nil {
		select {
		case a.treeSem <- struct{}{}:
			defer func() { <-a.treeSem }()
		case <-r.Context().Done():
			metrics.TreeRequestsTotal.WithLabelValues("503").Inc()
			writeError(w, http.StatusServiceUnavailable, "tree scan cancelled while waiting for a slot")
			return
		}
	}

	reqDir, err := a.treeStore.NewRequestDir()
	if err != nil {
		a.logger.Error().Str("request_id", reqID).Err(err).Msg("failed to create tree scratch directory")
		metrics.TreeRequestsTotal.WithLabelValues("500").Inc()
		writeError(w, http.StatusInternalServerError, "failed to allocate scratch directory")
		return
	}
	defer func() {
		if cerr := reqDir.Cleanup(); cerr != nil {
			a.logger.Warn().Str("request_id", reqID).Err(cerr).Msg("tree scratch cleanup failed")
		}
	}()

	// ---- unpack stage ----
	unpackStart := time.Now()
	files, totalBytes, status, err := readTreeRequest(w, r, reqDir, a.config.Server.MaxBodyBytes, a.config.Server.Tree.MaxFiles)
	metrics.TreeDurationSeconds.WithLabelValues("unpack").Observe(time.Since(unpackStart).Seconds())
	if err != nil {
		metrics.TreeRequestsTotal.WithLabelValues(strconv.Itoa(status)).Inc()
		writeError(w, status, err.Error())
		return
	}
	metrics.TreeFiles.Observe(float64(len(files)))

	// ---- detect stage ----
	detectStart := time.Now()
	raw, errs := detector.RunTree(r.Context(), detector.TreeInput{
		Dir:   reqDir.Root(),
		Files: files,
	}, a.detectors, a.detectSem, a.config.Server.Tree.DetectTimeout)
	metrics.TreeDurationSeconds.WithLabelValues("detect").Observe(time.Since(detectStart).Seconds())

	// Release tmpfs bytes as soon as subprocess detectors finish; adjudication
	// reads the in-memory file index and never touches the scratch directory.
	if cerr := reqDir.Cleanup(); cerr != nil {
		a.logger.Warn().Str("request_id", reqID).Err(cerr).Msg("tree scratch cleanup failed")
	}

	for name, derr := range errs {
		a.logger.Warn().Str("detector", name).Str("request_id", reqID).Err(derr).Msg("tree detector returned error")
		metrics.DetectorErrorsTotal.WithLabelValues(name).Inc()
	}
	for _, f := range raw {
		metrics.DetectorFindingsTotal.WithLabelValues(f.DetectorType).Inc()
	}

	if len(errs) > 0 && len(raw) == 0 {
		summary := detectorErrorSummary(errs)
		a.logger.Warn().Str("request_id", reqID).Str("detectors", summary).Msg("tree scan inconclusive, returning 503")
		metrics.TreeRequestsTotal.WithLabelValues("503").Inc()
		writeError(w, http.StatusServiceUnavailable, "scan inconclusive: "+summary)
		return
	}

	deduped := detector.Dedup(raw)

	// ---- LLM stage (low priority behind /check) ----
	result, err := a.adjudicator.AdjudicateTree(r.Context(), files, deduped)
	if err != nil {
		status := http.StatusBadGateway
		if errors.Is(err, llm.ErrQueueFull) {
			status = http.StatusServiceUnavailable
		}
		a.logger.Error().Str("request_id", reqID).Err(err).Msg("tree adjudicate failed")
		metrics.TreeRequestsTotal.WithLabelValues(strconv.Itoa(status)).Inc()
		writeError(w, status, err.Error())
		return
	}
	if result.LLMInvoked {
		metrics.TreeDurationSeconds.WithLabelValues("llm").Observe(result.LLMLatency.Seconds())
	}

	fp := func(string) string { return "" }
	if caller.fingerprints {
		fp = func(v string) string {
			return fingerprint.Of(a.config.Fingerprint.Key, a.config.Fingerprint.Version, v)
		}
	}
	verdicts := mergeVerdicts(deduped, result.Verdicts, fp)
	confirmed, dismissed, unreviewed := countVerdicts(verdicts)
	metrics.VerdictsTotal.WithLabelValues(apitypes.VerdictConfirmed).Add(float64(confirmed))
	metrics.VerdictsTotal.WithLabelValues(apitypes.VerdictDismissed).Add(float64(dismissed))
	metrics.VerdictsTotal.WithLabelValues(apitypes.VerdictUnreviewed).Add(float64(unreviewed))

	total := time.Since(start)
	resp := apitypes.CheckResponse{
		RequestID: reqID,
		Verdicts:  verdicts,
		Stats: apitypes.Stats{
			DetectorsRun:   detectorNames(a.detectors),
			RawFindings:    len(raw),
			AfterDedup:     len(deduped),
			Confirmed:      confirmed,
			Dismissed:      dismissed,
			Unreviewed:     unreviewed,
			LLMInvoked:     result.LLMInvoked,
			LLMCalls:       result.LLMCalls,
			LLMModel:       a.config.LLM.Model,
			LLMLatencyMs:   result.LLMLatency.Milliseconds(),
			TotalLatencyMs: total.Milliseconds(),
			Truncated:      result.Truncated,
			DetectorErrors: detectorErrorList(errs),
		},
	}
	metrics.TreeDurationSeconds.WithLabelValues("total").Observe(total.Seconds())
	metrics.TreeRequestsTotal.WithLabelValues("200").Inc()
	writeJSON(w, http.StatusOK, resp)

	a.logger.Info().
		Str("request_id", reqID).
		Str("client", caller.name).
		Str("remote_addr", r.RemoteAddr).
		Int("files", len(files)).
		Int("tree_bytes", totalBytes).
		Int("raw_findings", len(raw)).
		Int("after_dedup", len(deduped)).
		Int("confirmed", confirmed).
		Int("dismissed", dismissed).
		Int("unreviewed", unreviewed).
		Bool("llm_invoked", result.LLMInvoked).
		Int("llm_calls", result.LLMCalls).
		Int64("llm_latency_ms", result.LLMLatency.Milliseconds()).
		Int64("total_ms", total.Milliseconds()).
		Bool("truncated", result.Truncated).
		Msg("scan_tree")

	a.writeTreeAudit(reqID, caller.name, r, len(files), totalBytes, deduped, &resp)
}

// readTreeRequest streams a multipart/form-data request directly into
// reqDir without using net/http's ParseMultipartForm (which spills to
// persistent /tmp). Every filename is read raw from Content-Disposition
// because mime/multipart's Part.FileName strips directory components.
func readTreeRequest(w http.ResponseWriter, r *http.Request, reqDir *tree.RequestDir, maxBodyBytes int64, maxFiles int) ([]detector.TreeFile, int, int, error) {
	mediaType, params, err := mime.ParseMediaType(r.Header.Get("Content-Type"))
	if err != nil || mediaType != "multipart/form-data" {
		return nil, 0, http.StatusBadRequest, &httpError{"content-type must be multipart/form-data"}
	}
	boundary := params["boundary"]
	if boundary == "" {
		return nil, 0, http.StatusBadRequest, &httpError{"missing multipart boundary"}
	}

	body := r.Body
	if maxBodyBytes > 0 {
		body = http.MaxBytesReader(w, r.Body, maxBodyBytes)
	}

	mr := multipart.NewReader(body, boundary)
	var (
		files      []detector.TreeFile
		totalBytes int
		partCount  int
	)
	for {
		part, err := mr.NextPart()
		if errors.Is(err, io.EOF) {
			break
		}
		if err != nil {
			if e := tooLarge(err); e != nil {
				return nil, 0, http.StatusRequestEntityTooLarge, e
			}
			return nil, 0, http.StatusBadRequest, &httpError{"invalid multipart body: " + err.Error()}
		}

		partCount++
		if maxFiles > 0 && partCount > maxFiles {
			_ = part.Close()
			return nil, 0, http.StatusRequestEntityTooLarge, fmt.Errorf("request exceeds %d files; split the request", maxFiles)
		}

		rawPath, err := rawPartFilename(part)
		if err != nil {
			_ = part.Close()
			return nil, 0, http.StatusBadRequest, err
		}
		if err := tree.ValidatePath(rawPath); err != nil {
			_ = part.Close()
			return nil, 0, http.StatusBadRequest, err
		}

		data, err := io.ReadAll(part)
		_ = part.Close()
		if err != nil {
			if e := tooLarge(err); e != nil {
				return nil, 0, http.StatusRequestEntityTooLarge, e
			}
			return nil, 0, http.StatusBadRequest, &httpError{"reading multipart part: " + err.Error()}
		}

		if err := reqDir.WriteFile(rawPath, data); err != nil {
			if errors.Is(err, tree.ErrTooManyDirs) {
				return nil, 0, http.StatusRequestEntityTooLarge, err
			}
			if errors.Is(err, tree.ErrInvalidPath) || errors.Is(err, tree.ErrPathConflict) {
				return nil, 0, http.StatusBadRequest, err
			}
			return nil, 0, http.StatusInternalServerError, errors.New("failed to materialize file")
		}

		totalBytes += len(data)
		files = append(files, detector.TreeFile{
			Path:    rawPath,
			Content: data,
		})
	}

	if len(files) == 0 {
		return nil, 0, http.StatusBadRequest, &httpError{"empty tree request"}
	}
	return files, totalBytes, http.StatusOK, nil
}

// rawPartFilename returns the unstripped filename parameter from a
// multipart part's Content-Disposition header. Unlike Part.FileName, it
// preserves directory separators and invalid characters so ValidatePath
// can check the exact path the client sent.
func rawPartFilename(p *multipart.Part) (string, error) {
	cd := p.Header.Get("Content-Disposition")
	if cd == "" {
		return "", &httpError{"part missing Content-Disposition"}
	}
	_, params, err := mime.ParseMediaType(cd)
	if err != nil {
		return "", &httpError{"invalid Content-Disposition: " + err.Error()}
	}
	name, ok := params["filename"]
	if !ok {
		return "", &httpError{"part missing filename"}
	}
	return name, nil
}

func (a *App) writeTreeAudit(reqID, clientName string, r *http.Request, fileCount, treeBytes int, deduped []detector.DedupedFinding, resp *apitypes.CheckResponse) {
	if a.audit == nil {
		return
	}
	reveal := a.config.Observability.Audit.RevealMatches

	matchByID := map[string]string{}
	for _, d := range deduped {
		matchByID[d.ID] = d.Match
	}

	verdicts := make([]audit.Verdict, len(resp.Verdicts))
	for i, v := range resp.Verdicts {
		av := audit.Verdict{
			ID:           v.ID,
			File:         v.File,
			Line:         v.Line,
			MatchPreview: v.MatchPreview,
			Verdict:      v.Verdict,
			Confidence:   v.Confidence,
			Reason:       v.Reason,
		}
		if reveal {
			av.Match = matchByID[v.ID]
		}
		verdicts[i] = av
	}

	entry := audit.Entry{
		RequestID:    reqID,
		Client:       clientName,
		RemoteAddr:   r.RemoteAddr,
		Files:        fileCount,
		TreeBytes:    treeBytes,
		DetectorsRun: resp.Stats.DetectorsRun,
		RawFindings:  resp.Stats.RawFindings,
		AfterDedup:   resp.Stats.AfterDedup,
		Confirmed:    resp.Stats.Confirmed,
		Dismissed:    resp.Stats.Dismissed,
		LLMInvoked:   resp.Stats.LLMInvoked,
		LLMCalls:     resp.Stats.LLMCalls,
		LLMModel:     resp.Stats.LLMModel,
		LLMLatencyMs: resp.Stats.LLMLatencyMs,
		TotalMs:      resp.Stats.TotalLatencyMs,
		Truncated:    resp.Stats.Truncated,
		Verdicts:     verdicts,
	}
	if err := a.audit.Write(entry); err != nil {
		a.logger.Error().Str("request_id", reqID).Err(err).Msg("audit write failed")
	}
}
