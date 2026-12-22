package compose

import (
	"context"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// healthcheckInspectFormat prints the first token of the image's
// Healthcheck.Test: CMD, CMD-SHELL or NONE.
const healthcheckInspectFormat = "{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{index .Config.Healthcheck.Test 0}}{{end}}{{end}}"

func imageDeclaresHealthcheck(ctx context.Context, r platform.CommandRunner, image string) bool {
	if strings.TrimSpace(image) == "" {
		return false
	}
	out, err := r.Run(ctx, "docker", "image", "inspect",
		"--format", healthcheckInspectFormat, image)
	if err != nil {
		return false
	}
	switch strings.TrimSpace(string(out)) {
	case "CMD", "CMD-SHELL":
		return true
	default:
		return false
	}
}
