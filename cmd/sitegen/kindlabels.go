package main

import "github.com/seolcu/hostveil/internal/model"

// kindLabels is the name of every remediation kind a finding can carry. The
// Korean pages use the same words, because the tool never translates them
// (TestTermsAreNotTranslated). RemediationUnset has no entry because no user is
// shown one.
var kindLabels = map[model.RemediationKind]string{
	model.RemediationAuto:        "Auto",
	model.RemediationReview:      "Review",
	model.RemediationManual:      "Manual",
	model.RemediationUnavailable: "Unavailable",
}

// kindInDocs inverts kindLabels: a Fix-column string to the kind it names.
var kindInDocs = func() map[string]model.RemediationKind {
	out := map[string]model.RemediationKind{}
	for kind, label := range kindLabels {
		out[label] = kind
	}
	return out
}()
