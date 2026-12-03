package compose

import (
	"context"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// imageDeclaresHealthcheck reports whether the image itself defines a
// HEALTHCHECK, which Docker runs when the compose file names none.
//
// ds012 asks a question about the container (its description says a failed
// service can appear healthy while it is down) and answers it from
// the compose file alone. That is not the same question. An image with
// `HEALTHCHECK` in its Dockerfile gets one whether or not the compose file
// repeats it, so a service running such an image was told to add a healthcheck
// it already had, while `docker ps` showed the container as `healthy` beside
// the finding saying it had none. The runtime half of this domain never had
// the bug: `docker inspect` reports the effective configuration, so it sees
// the image's own.
//
// A miss keeps the finding. "I could not inspect the image" is not "the image
// declares nothing", and of the two ways to be wrong here, reporting a
// healthcheck that is already there costs the operator a moment and hiding a
// missing one costs them the thing the check is for.
const healthcheckInspectFormat = "{{if .Config.Healthcheck}}{{if .Config.Healthcheck.Test}}{{index .Config.Healthcheck.Test 0}}{{end}}{{end}}"

func imageDeclaresHealthcheck(ctx context.Context, r platform.CommandRunner, image string) bool {
	if strings.TrimSpace(image) == "" {
		return false
	}
	// The format prints the first token of Healthcheck.Test (CMD, CMD-SHELL,
	// or NONE) so a daemon answering anything unexpected is a miss and an
	// image that disables healthchecks with HEALTHCHECK NONE is treated as
	// having none.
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
