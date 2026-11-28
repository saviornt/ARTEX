package server

import (
	"encoding/json"
	"fmt"

	"github.com/Autumn-27/artex/db"
	"github.com/Autumn-27/artex/reaevidence"
)

// REAEvidenceInput carries one REA Evidence record (the structuredContent of a REA MCP
// tool result) plus the task/graph context needed to write it back into ARTEX.
type REAEvidenceInput struct {
	TaskID int64
	NodeID int64  // exploration-graph node that dispatched the RE intent (0 if none)
	Worker string // worker identity, for finding attribution

	// StructuredContent is the REA tool result's structuredContent, verbatim.
	StructuredContent json.RawMessage

	// RegisterArtifact authorizes creating the artifact asset if it is not already
	// registered. The caller sets this ONLY after the operator authorized this
	// artifact for the task (the Phase 2 scope gate). When false, evidence for an
	// unregistered artifact is refused rather than silently ingested.
	RegisterArtifact bool

	// ArtifactSource records where the artifact came from (URL, endpoint, upload),
	// used only when registering a new artifact asset.
	ArtifactSource string

	// Record, when true, also creates a finding bound to this evidence. Many RE tool
	// results are facts, not findings; the caller decides which rise to a finding.
	Record     bool
	VulnClass  string // finding class when Record is true (e.g. "embedded-secret")
	Name       string // finding name; defaults to the mapped fact title
	Severity   string // finding severity; defaults to "info"
	POE        int    // proof-of-exploitation level 0-4 for a recorded finding
}

// REAEvidenceResult reports what ApplyREAEvidence wrote.
type REAEvidenceResult struct {
	EvidenceID    string
	ArtifactAsset int64
	FindingID     int64 // 0 when no finding was recorded
	Verified      bool
}

// ApplyREAEvidence maps one REA Evidence record into ARTEX: it resolves (or, when
// authorized, registers) the artifact asset keyed by the record's subject SHA256,
// then optionally records a finding anchored to that asset with the full record as its
// bound proof and the record's limitations as the verification note. A finding is only
// marked verified when the record is independently verifiable (a retained evidence id
// plus a concrete normalized_result) — mirroring ARTEX's bound-proof rule for network
// findings.
//
// Wiring: the worker calls this after an `mcp__rea__*` evidence-producing tool returns,
// passing the result's structuredContent. See docs/integration_plans/rea-mcp-contract.md
// for the mapping contract.
func (s *Server) ApplyREAEvidence(in REAEvidenceInput) (REAEvidenceResult, error) {
	var res REAEvidenceResult

	rec, err := reaevidence.Parse(in.StructuredContent)
	if err != nil {
		return res, err
	}
	m := rec.Map()
	res.EvidenceID = m.EvidenceID

	sha := m.Artifact.SHA256
	if sha == "" {
		return res, fmt.Errorf("rea evidence %s has no subject sha256", m.EvidenceID)
	}

	store := s.m.pg.Assets()

	// Scope gate: the artifact must be a registered (operator-authorized) asset, unless
	// the caller explicitly authorized registration for this task.
	asset, err := store.ArtifactBySHA256(sha)
	if err != nil {
		return res, fmt.Errorf("resolve artifact %s: %w", sha, err)
	}
	if asset == nil && !in.RegisterArtifact {
		return res, fmt.Errorf("artifact %s is not an authorized target for this task; "+
			"register it before analyzing (Phase 2 scope gate)", sha)
	}

	var size *int64
	assetID, err := store.UpsertArtifact(db.UpsertArtifactReq{
		SHA256: sha,
		Name:   m.Artifact.Name,
		Format: m.Artifact.Format,
		Family: m.Artifact.Family,
		Size:   size,
		Source: in.ArtifactSource,
		TaskID: in.TaskID,
	})
	if err != nil {
		return res, fmt.Errorf("upsert artifact %s: %w", sha, err)
	}
	res.ArtifactAsset = assetID

	if !in.Record {
		return res, nil
	}

	name := in.Name
	if name == "" {
		name = m.FactTitle
	}
	severity := in.Severity
	if severity == "" {
		severity = "info"
	}
	findingID, err := s.m.pg.AddFinding(in.TaskID, in.NodeID, in.VulnClass, name, severity,
		m.FactTitle, m.EvidenceJSON, in.Worker, []int64{assetID})
	if err != nil {
		return res, fmt.Errorf("add rea finding: %w", err)
	}
	res.FindingID = findingID

	// Verification: verified only when the record stands on its own evidence.
	status := db.VerificationUnverified
	if rec.Verifiable() {
		status = db.VerificationVerified
		res.Verified = true
	}
	poe := in.POE
	if poe < 0 || poe > 4 {
		poe = 0
	}
	if err := s.m.pg.SetFindingVerification(findingID, status, poe, m.VerificationNote); err != nil {
		return res, fmt.Errorf("set rea finding verification: %w", err)
	}

	return res, nil
}
