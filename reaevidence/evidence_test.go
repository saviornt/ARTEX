package reaevidence

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// sample is a real rea-agents@6.10.1 Evidence record (inspect_byte_entropy), captured
// live and checked in as a fixture. See docs/integration_plans/rea-mcp-contract.md.
func sample(t *testing.T) []byte {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", "byte_entropy.json"))
	if err != nil {
		t.Fatalf("read fixture: %v", err)
	}
	return b
}

func TestParseRealRecord(t *testing.T) {
	r, err := Parse(sample(t))
	if err != nil {
		t.Fatalf("Parse: %v", err)
	}
	if r.EvidenceFormat != 2 {
		t.Errorf("evidence_format = %d, want 2", r.EvidenceFormat)
	}
	if !strings.HasPrefix(r.EvidenceID, "ev_") {
		t.Errorf("evidence_id = %q, want ev_ prefix", r.EvidenceID)
	}
	if r.Operation != "inspect_byte_entropy" {
		t.Errorf("operation = %q", r.Operation)
	}
	if r.Provider.ID != "byte-entropy" {
		t.Errorf("provider.id = %q", r.Provider.ID)
	}
	if r.Subject.Identity.SHA256 == "" {
		t.Error("subject.identity.sha256 is empty")
	}
	if r.Subject.Name != "fixture.txt" {
		t.Errorf("subject.name = %q", r.Subject.Name)
	}
	if len(r.Limitations) == 0 {
		t.Error("expected top-level limitations")
	}
}

func TestParseRejectsNonRecord(t *testing.T) {
	if _, err := Parse([]byte(`{"hello":"world"}`)); err == nil {
		t.Fatal("expected error for object without evidence_id")
	}
	if _, err := Parse([]byte(`not json`)); err == nil {
		t.Fatal("expected error for invalid JSON")
	}
}

func TestArtifactProjection(t *testing.T) {
	r, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	a := r.Artifact()
	if a.SHA256 != strings.ToLower(r.Subject.Identity.SHA256) {
		t.Errorf("artifact sha256 mismatch: %q", a.SHA256)
	}
	if a.Name != "fixture.txt" {
		t.Errorf("artifact name = %q", a.Name)
	}
	if a.Format != "file" {
		t.Errorf("artifact format = %q, want file", a.Format)
	}
}

func TestMapProducesBoundProofAndTitle(t *testing.T) {
	r, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	m := r.Map()
	if m.EvidenceID != r.EvidenceID {
		t.Errorf("mapped evidence id = %q", m.EvidenceID)
	}
	if m.FactTitle != "inspect_byte_entropy on fixture.txt" {
		t.Errorf("fact title = %q", m.FactTitle)
	}
	// EvidenceJSON must be the record round-tripped (the bound proof).
	var back Record
	if err := json.Unmarshal([]byte(m.EvidenceJSON), &back); err != nil {
		t.Fatalf("evidence json not valid: %v", err)
	}
	if back.EvidenceID != r.EvidenceID {
		t.Error("bound proof lost its evidence id")
	}
	// The byte-entropy record carries limitations that must surface in the note.
	if !strings.Contains(m.VerificationNote, "Entropy") {
		t.Errorf("verification note missing limitations: %q", m.VerificationNote)
	}
}

func TestVerifiableRequiresConcreteResult(t *testing.T) {
	r, err := Parse(sample(t))
	if err != nil {
		t.Fatal(err)
	}
	if !r.Verifiable() {
		t.Error("a complete record with a normalized_result should be verifiable")
	}

	// A session-retained summary (parent_evidence_id pointer, as analyze_function
	// returns without detail) is NOT independently verifiable.
	summary := *r
	summary.NormalizedResult = json.RawMessage(`{"parent_evidence_id":"ev_abc"}`)
	if summary.Verifiable() {
		t.Error("a summary pointing at a parent dossier must not be verifiable on its own")
	}

	noResult := *r
	noResult.NormalizedResult = nil
	if noResult.Verifiable() {
		t.Error("a record without a normalized_result must not be verifiable")
	}
}
