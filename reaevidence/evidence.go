// Package reaevidence maps canonical REA (rea-agents) Evidence records, returned by
// the REA MCP server's evidence-producing tools, into the shape ARTEX uses: an
// artifact asset keyed by content hash, a knowledge-graph fact, and the inputs for a
// finding with a bound proof.
//
// The record shape is captured empirically from rea-agents@6.10.1 (evidence_format 2)
// and documented in docs/integration_plans/rea-mcp-contract.md. This package is pure
// (no DB, no network) so it can be unit-tested against a real captured record; the
// server-side applier in package server turns a Mapped value into asset/fact/finding
// writes.
package reaevidence

import (
	"encoding/json"
	"fmt"
	"strings"
)

// Record is one canonical REA Evidence record (evidence_format 2). Fields REA may
// omit are left zero/nil; unknown fields are ignored.
type Record struct {
	EvidenceID           string            `json:"evidence_id"`
	EvidenceFormat       int               `json:"evidence_format"`
	Subject              Subject           `json:"subject"`
	Provider             Provider          `json:"provider"`
	AnalysisProfile      json.RawMessage   `json:"analysis_profile"`
	PredicateType        string            `json:"predicate_type"`
	Operation            string            `json:"operation"`
	Parameters           json.RawMessage   `json:"parameters"`
	RawResult            json.RawMessage   `json:"raw_result"`
	NormalizedResult     json.RawMessage   `json:"normalized_result"`
	Confidence           string            `json:"confidence"`
	Authority            string            `json:"authority"`
	Environment          json.RawMessage   `json:"environment"`
	Limitations          []string          `json:"limitations"`
	RelationshipCoverage json.RawMessage   `json:"relationship_coverage"`
	Locations            []Location        `json:"locations"`
	EvidenceLinks        []json.RawMessage `json:"evidence_links"`
	CallerInputPath      string            `json:"caller_input_path"`
}

// Subject identifies the analyzed artifact.
type Subject struct {
	Identity  Identity `json:"identity"`
	Name      string   `json:"name"`
	LocalPath string   `json:"local_path"`
}

// Identity is the content identity of the artifact.
type Identity struct {
	Kind         string          `json:"kind"`
	SHA256       string          `json:"sha256"`
	Selection    json.RawMessage `json:"selection"`
	Format       string          `json:"format"`
	Architecture string          `json:"architecture"`
}

// Provider names the REA analysis provider that produced the record.
type Provider struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Version string `json:"version"`
}

// Location points at where in the artifact the evidence was found.
type Location struct {
	Kind string `json:"kind"`
	Path string `json:"path"`
}

// Parse reads one REA Evidence record. The MCP tool result's structuredContent IS the
// record (see the contract), so callers pass that object's bytes directly.
func Parse(raw []byte) (*Record, error) {
	var r Record
	if err := json.Unmarshal(raw, &r); err != nil {
		return nil, fmt.Errorf("reaevidence: parse: %w", err)
	}
	if r.EvidenceID == "" {
		return nil, fmt.Errorf("reaevidence: record has no evidence_id (not a REA Evidence record)")
	}
	return &r, nil
}

// Artifact is the artifact-asset projection of a record: enough to upsert the asset
// that RE facts and findings anchor to. SHA256 is the dedup key.
type Artifact struct {
	SHA256 string
	Name   string
	Format string
	Family string
}

// Artifact projects the record's subject into an artifact-asset request.
func (r *Record) Artifact() Artifact {
	return Artifact{
		SHA256: strings.ToLower(strings.TrimSpace(r.Subject.Identity.SHA256)),
		Name:   r.Subject.Name,
		Format: r.Subject.Identity.Format,
		Family: r.Subject.Identity.Architecture,
	}
}

// Mapped is the ARTEX projection of a record: an artifact plus the fact/finding fields.
type Mapped struct {
	Artifact         Artifact
	EvidenceID       string // bind to the finding as its proof id
	Operation        string // the REA tool that produced it
	ProviderID       string
	FactTitle        string // short, human label for the knowledge-graph fact
	EvidenceJSON     string // the full record, stored verbatim as the bound proof
	VerificationNote string // limitations joined; shown with the finding
	// Confidence / Authority feed the finding's PoE assessment.
	Confidence string
	Authority  string
}

// Map projects a record into the ARTEX fact/finding fields. It never invents data: the
// title is derived from the operation and subject, and the evidence is the record itself.
func (r *Record) Map() Mapped {
	name := r.Subject.Name
	if name == "" {
		name = shortHash(r.Subject.Identity.SHA256)
	}
	title := r.Operation
	if title == "" {
		title = r.Provider.ID
	}
	// Store the whole record as the bound proof, indented for human review.
	proof, _ := json.MarshalIndent(r, "", "  ")
	return Mapped{
		Artifact:         r.Artifact(),
		EvidenceID:       r.EvidenceID,
		Operation:        r.Operation,
		ProviderID:       r.Provider.ID,
		FactTitle:        fmt.Sprintf("%s on %s", title, name),
		EvidenceJSON:     string(proof),
		VerificationNote: r.limitationsNote(),
		Confidence:       r.Confidence,
		Authority:        r.Authority,
	}
}

// Verifiable reports whether the record can support a VERIFIED finding: it must carry a
// retained evidence id and a concrete normalized result (the RE analogue of a bound
// request/response plus a verbatim quote). A record that is only a session-retained
// summary (REA returns these from analyze_function without detail) carries a
// parent_evidence_id pointer instead of the dossier and is NOT independently verifiable.
func (r *Record) Verifiable() bool {
	if r.EvidenceID == "" {
		return false
	}
	if len(r.NormalizedResult) == 0 {
		return false
	}
	var nr map[string]json.RawMessage
	if err := json.Unmarshal(r.NormalizedResult, &nr); err == nil {
		if _, isSummary := nr["parent_evidence_id"]; isSummary {
			return false
		}
	}
	return true
}

// limitationsNote joins top-level and nested normalized_result limitations into a single
// note. REA records always carry caveats; surfacing them is part of honest verification.
func (r *Record) limitationsNote() string {
	seen := map[string]bool{}
	var out []string
	add := func(ls []string) {
		for _, l := range ls {
			l = strings.TrimSpace(l)
			if l != "" && !seen[l] {
				seen[l] = true
				out = append(out, l)
			}
		}
	}
	add(r.Limitations)
	// normalized_result may nest its own limitations array.
	if len(r.NormalizedResult) > 0 {
		var nr struct {
			Limitations []string `json:"limitations"`
		}
		if err := json.Unmarshal(r.NormalizedResult, &nr); err == nil {
			add(nr.Limitations)
		}
	}
	return strings.Join(out, "\n")
}

func shortHash(h string) string {
	h = strings.TrimSpace(h)
	if len(h) > 12 {
		return h[:12]
	}
	return h
}
