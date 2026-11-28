package reaevidence

import (
	"encoding/json"
	"strings"
)

// Retest verdicts, matching db.RecordFindingRetestResult's accepted vocabulary.
const (
	VerdictReproduced   = "reproduced"
	VerdictFixed        = "fixed"
	VerdictInconclusive = "inconclusive"
)

// comparisonResult is the normalized_result of a REA artifact/application comparison
// (predicate rea.artifact-comparison). Captured from rea-agents@6.10.1; see
// docs/integration_plans/rea-compare-sample.json.
type comparisonResult struct {
	Status  string `json:"status"` // "unchanged" | "changed" | ...
	Summary struct {
		Unchanged     int `json:"unchanged"`
		Added         int `json:"added"`
		Removed       int `json:"removed"`
		Changed       int `json:"changed"`
		Unknown       int `json:"unknown"`
		Contradiction int `json:"contradiction"`
	} `json:"summary"`
	Changes                      []json.RawMessage `json:"changes"`
	IntegrityMismatchEvidenceIDs []string          `json:"integrity_mismatch_evidence_ids"`
	Limitations                  []string          `json:"limitations"`
}

// IsComparison reports whether the record is a REA comparison (compare_artifacts,
// compare_functions, compare_managed_members, …), whose outcome can drive a retest.
func (r *Record) IsComparison() bool {
	if strings.Contains(r.PredicateType, "comparison") {
		return true
	}
	return strings.HasPrefix(r.Operation, "compare_")
}

// Comparison is the structural reading of a comparison record.
type Comparison struct {
	Status      string // raw REA status, e.g. "unchanged" / "changed"
	Equivalent  bool   // the two sides are identical in the compared inventory
	ChangeCount int    // added + removed + changed
	Integrity   bool   // an integrity mismatch was reported (result is untrustworthy)
	Limitations []string
}

// Comparison reads the record's normalized_result into a structural verdict. Returns
// nil when the record is not a comparison or has no parseable result.
func (r *Record) Comparison() *Comparison {
	if !r.IsComparison() || len(r.NormalizedResult) == 0 {
		return nil
	}
	var cr comparisonResult
	if err := json.Unmarshal(r.NormalizedResult, &cr); err != nil {
		return nil
	}
	c := &Comparison{
		Status:      cr.Status,
		ChangeCount: cr.Summary.Added + cr.Summary.Removed + cr.Summary.Changed,
		Integrity:   len(cr.IntegrityMismatchEvidenceIDs) > 0 || cr.Summary.Contradiction > 0,
		Limitations: cr.Limitations,
	}
	c.Equivalent = cr.Status == "unchanged" && c.ChangeCount == 0 && !c.Integrity
	return c
}

// SuggestVerdict maps a comparison of the ORIGINAL evidence against a re-analysis of the
// CURRENT build into a retest verdict, conservatively:
//
//   - integrity mismatch  -> inconclusive (the comparison itself cannot be trusted)
//   - equivalent          -> reproduced   (the analyzed construct is byte-for-byte present)
//   - changed / unknown   -> inconclusive (a change does NOT prove THE finding is fixed; a
//     rebuild changes bytes for unrelated reasons — the retester must confirm the specific
//     vulnerable element is gone before calling it fixed)
//
// It deliberately never returns "fixed" on its own: "fixed" requires confirming the
// specific vulnerable element no longer holds, which is the retester's judgment, not a
// bare diff. The second return value is a human-readable rationale.
func (c *Comparison) SuggestVerdict() (string, string) {
	if c == nil {
		return VerdictInconclusive, "no parseable comparison result"
	}
	if c.Integrity {
		return VerdictInconclusive, "integrity mismatch: the comparison cannot be trusted; re-acquire the artifact"
	}
	if c.Equivalent {
		return VerdictReproduced, "the analyzed inventory is unchanged from the original evidence; the construct is still present"
	}
	return VerdictInconclusive, "the artifact changed (" +
		itoa(c.ChangeCount) + " change(s)); confirm whether the specific vulnerable element is gone before calling it fixed"
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [20]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
