package report

import "github.com/seolcu/hostveil/internal/model"

// sampleReport has a High finding with a fix, a Medium one with WhyNoFix, a
// fixed one that must not be exported, and a skipped domain.
func sampleReport() model.Report {
	high := model.NewFinding("ssh.rootlogin", "SSH permits root login with a password",
		model.SeverityHigh, model.SourceSSH, model.RemediationReview,
		model.WithDescription("An attacker who guesses or steals the root password can log in directly."),
		model.WithHowToFix("Set PermitRootLogin to no or prohibit-password in sshd_config."),
		model.WithEvidence("PermitRootLogin", "yes"))
	// Engine.classify sets these, and this package cannot import internal/core.
	high.FixBenefit = "Keeps key-based root access working while removing the one thing root " +
		"logins are dangerous for: a guessable or stolen password."
	high.FixSideEffect = "Keep a working key for root, or use a sudo user instead."

	medium := model.NewFinding("agent.dockersock", "Container has the Docker socket mounted",
		model.SeverityMedium, model.SourceAgent, model.RemediationManual,
		model.WithDescription("A container with the Docker socket can control every other container on the host."),
		model.WithService("portainer"))
	medium.WhyNoFix = "Removing the mount would break the container's intended function; Hostveil cannot judge that trade-off."

	fixed := model.NewFinding("ssh.x11forwarding", "X11 forwarding is enabled",
		model.SeverityLow, model.SourceSSH, model.RemediationAuto)
	fixed.Fixed = true

	findings := []model.Finding{high, medium, fixed}
	states := map[model.Source]model.ScanState{
		model.SourceSSH:   model.ScanDone,
		model.SourceAgent: model.ScanDone,
		model.SourceCVE:   model.ScanSkipped,
	}
	score := model.ScoreReport(findings, states)

	domains := []model.DomainResult{
		{Source: model.SourceSSH, State: model.ScanDone, FindingCount: 1},
		{Source: model.SourceAgent, State: model.ScanDone, FindingCount: 1},
		{Source: model.SourceCVE, State: model.ScanSkipped, Reason: "trivy is not installed"},
	}

	return model.Report{Findings: findings, Score: score, Domains: domains}
}
