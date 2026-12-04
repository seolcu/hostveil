package main

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
)

var remoteRunner platform.CommandRunner = platform.DefaultRunner{}

// runRemoteScan executes `hostveil scan --json` on a remote host over SSH and
// decodes its report locally. Because `hostveil scan` exits 1 when HIGH
// findings are present, valid JSON output is accepted even on a non-zero exit.
func runRemoteScan(ctx context.Context, target, only, skip string) (model.Report, error) {
	target = strings.TrimSpace(target)
	if target == "" || strings.HasPrefix(target, "-") {
		return model.Report{}, fmt.Errorf("invalid --ssh target %q", target)
	}
	remoteCmd := []string{"hostveil", "scan", "--json"}
	if only != "" {
		remoteCmd = append(remoteCmd, "--only", only)
	}
	if skip != "" {
		remoteCmd = append(remoteCmd, "--skip", skip)
	}
	for _, d := range withDomains {
		remoteCmd = append(remoteCmd, "--with", d.String())
	}

	argv := []string{
		"-o", "BatchMode=yes",
		"-o", "ConnectTimeout=15",
		"--",
		target,
		strings.Join(remoteCmd, " "),
	}
	out, err := remoteRunner.Run(ctx, "ssh", argv...)
	trimmed := bytes.TrimSpace(out)
	if len(trimmed) > 0 && trimmed[0] == '{' {
		var rep model.Report
		if jerr := json.Unmarshal(trimmed, &rep); jerr == nil && (len(rep.Domains) > 0 || rep.Score.Applicable) {
			return rep, nil
		}
	}
	if err != nil {
		return model.Report{}, fmt.Errorf("remote scan on %s failed (ensure hostveil is installed on the target and SSH key auth works): %w", target, err)
	}
	return model.Report{}, fmt.Errorf("remote scan on %s returned unreadable output", target)
}
