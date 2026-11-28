package reaevidence

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, name string) *Record {
	t.Helper()
	b, err := os.ReadFile(filepath.Join("testdata", name))
	if err != nil {
		t.Fatalf("read %s: %v", name, err)
	}
	r, err := Parse(b)
	if err != nil {
		t.Fatalf("parse %s: %v", name, err)
	}
	return r
}

func TestIsComparison(t *testing.T) {
	if !load(t, "compare_changed.json").IsComparison() {
		t.Error("compare_artifacts record should be a comparison")
	}
	if load(t, "byte_entropy.json").IsComparison() {
		t.Error("inspect_byte_entropy must not be a comparison")
	}
}

func TestComparisonUnchangedReproduced(t *testing.T) {
	r := load(t, "compare_unchanged.json")
	c := r.Comparison()
	if c == nil {
		t.Fatal("expected a comparison reading")
	}
	if !c.Equivalent {
		t.Errorf("unchanged compare should be Equivalent, got status=%q changes=%d", c.Status, c.ChangeCount)
	}
	v, why := c.SuggestVerdict()
	if v != VerdictReproduced {
		t.Errorf("verdict = %q (%s), want reproduced", v, why)
	}
}

func TestComparisonChangedInconclusive(t *testing.T) {
	r := load(t, "compare_changed.json")
	c := r.Comparison()
	if c == nil {
		t.Fatal("expected a comparison reading")
	}
	if c.Equivalent {
		t.Error("changed compare must not be Equivalent")
	}
	if c.ChangeCount < 1 {
		t.Errorf("changed compare should report at least one change, got %d", c.ChangeCount)
	}
	// A bare diff must never auto-conclude "fixed".
	v, why := c.SuggestVerdict()
	if v != VerdictInconclusive {
		t.Errorf("verdict = %q (%s), want inconclusive (a diff is not proof of a fix)", v, why)
	}
}

func TestComparisonIntegrityMismatchInconclusive(t *testing.T) {
	c := &Comparison{Status: "changed", ChangeCount: 0, Integrity: true}
	if v, _ := c.SuggestVerdict(); v != VerdictInconclusive {
		t.Errorf("integrity mismatch verdict = %q, want inconclusive", v)
	}
}

func TestNonComparisonHasNoReading(t *testing.T) {
	if load(t, "byte_entropy.json").Comparison() != nil {
		t.Error("a non-comparison record must yield no comparison reading")
	}
}
