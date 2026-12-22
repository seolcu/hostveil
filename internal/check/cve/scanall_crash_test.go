package cve

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// panicOnImage panics for one image and fails for every other, so the other
// target cannot pass for a clean scan.
type panicOnImage struct{ image string }

func (r panicOnImage) Run(_ context.Context, _ string, args ...string) ([]byte, error) {
	for _, a := range args {
		if a == r.image {
			panic("a parser bug reading trivy's output for " + a)
		}
	}
	return nil, errTrivyStub
}

func (r panicOnImage) LookPath(string) (string, error) { return "/usr/bin/trivy", nil }

var errTrivyStub = errors.New("stub trivy failure")

// scanAll runs its scans in goroutines that check.runOne's recover does not reach.
func TestAPanicScanningOneImageDoesNotTakeTheProcessWithIt(t *testing.T) {
	targets := []target{
		{image: "bad:latest", standalone: true},
		{image: "trivy-unreachable:latest", standalone: true},
	}
	r := panicOnImage{image: "bad:latest"}

	findings, failed, firstErr := scanAll(context.Background(), r, targets, &resultCache{})

	if len(findings) != 0 {
		t.Errorf("got %d findings from two failing targets, want 0", len(findings))
	}
	if failed != 2 {
		t.Errorf("got failed=%d, want 2 (both targets errored, one by panic)", failed)
	}
	if firstErr == nil {
		t.Fatal("scanAll returned no error at all for two failing targets")
	}
}

func TestAPanicScanningOneImageIsReportedByName(t *testing.T) {
	targets := []target{{image: "bad:latest", standalone: true}}
	r := panicOnImage{image: "bad:latest"}

	_, failed, firstErr := scanAll(context.Background(), r, targets, &resultCache{})
	if failed != 1 || firstErr == nil {
		t.Fatalf("got failed=%d err=%v, want one failure naming the image", failed, firstErr)
	}
	if !strings.Contains(firstErr.Error(), "bad:latest") {
		t.Errorf("the recovered error does not name the image that panicked: %v", firstErr)
	}
}
