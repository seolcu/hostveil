package check

import (
	"errors"
	"strings"
	"testing"
)

func TestCoverageWithNoGapsIsNotAnError(t *testing.T) {
	var cov Coverage
	cov.Covered(7)
	if err := cov.Err(); err != nil {
		t.Errorf("a complete scan produced %v", err)
	}

	var empty Coverage
	if err := empty.Err(); err != nil {
		t.Errorf("the zero ledger produced %v", err)
	}
}

func TestCoverageReportsEveryGap(t *testing.T) {
	var cov Coverage
	cov.Covered(4)
	cov.Missed(2, "cannot parse two compose files")
	cov.Missed(1, "one image would not scan")

	var partial *PartialError
	if err := cov.Err(); !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	if partial.Covered != 4 || partial.Total != 7 {
		t.Errorf("coverage = %d/%d, want 4/7", partial.Covered, partial.Total)
	}
	for _, want := range []string{"cannot parse two compose files", "one image would not scan"} {
		if !strings.Contains(partial.Reason, want) {
			t.Errorf("reason %q is missing %q", partial.Reason, want)
		}
	}
	if !strings.HasPrefix(partial.Reason, "cannot parse two compose files; ") {
		t.Errorf("reasons were reordered or joined wrongly: %q", partial.Reason)
	}
}

func TestCoverageCountlessGapStillDegrades(t *testing.T) {
	var cov Coverage
	cov.Covered(3)
	cov.Missed(0, "cannot enumerate standalone containers")

	err := cov.Err()
	if err == nil {
		t.Fatal("a gap with no unit count was treated as full coverage")
	}
	// Covered == Total here, so a fraction would read as a complete scan.
	if strings.Contains(err.Error(), "covered") {
		t.Errorf("a countless gap claimed a coverage fraction: %q", err.Error())
	}
}

func TestCoverageSuppressedReasonStillCounts(t *testing.T) {
	var cov Coverage
	cov.Covered(1)
	cov.Missed(1, "cannot read the docker socket")
	cov.Missed(1, "")

	var partial *PartialError
	if err := cov.Err(); !errors.As(err, &partial) {
		t.Fatalf("want a PartialError, got %v", err)
	}
	if partial.Covered != 1 || partial.Total != 3 {
		t.Errorf("coverage = %d/%d, want 1/3", partial.Covered, partial.Total)
	}
	if strings.Count(partial.Reason, ";") != 0 {
		t.Errorf("the suppressed reason was emitted anyway: %q", partial.Reason)
	}
}

func TestCoverageOnlySuppressedReasonsIsClean(t *testing.T) {
	var cov Coverage
	cov.Covered(1)
	cov.Missed(1, "")
	if err := cov.Err(); err != nil {
		t.Errorf("a ledger with no sayable reason produced %v", err)
	}
}
