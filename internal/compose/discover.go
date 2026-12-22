package compose

import (
	"context"
	"encoding/json"
	"fmt"
	"slices"
	"sort"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// Discover lists the compose projects docker knows about and resolves each
// one's effective configuration.
//
// A project that cannot be resolved is skipped so that it does not hide the
// others. Its path is in the second value, which callers must report: a skipped
// project is ground the scan did not cover.
func Discover(ctx context.Context, r platform.CommandRunner) ([]Project, []string, error) {
	out, err := r.Run(ctx, "docker", "compose", "ls", "--all", "--format", "json")
	if err != nil {
		return nil, nil, fmt.Errorf("list compose projects: %w", err)
	}
	return parseDiscovery(ctx, r, out)
}

type dockerProject struct {
	Name        string `json:"Name"`
	ConfigFiles string `json:"ConfigFiles"`
}

func parseDiscovery(ctx context.Context, r platform.CommandRunner, out []byte) ([]Project, []string, error) {
	var entries []dockerProject
	if err := json.Unmarshal(out, &entries); err != nil {
		return nil, nil, err
	}
	var projects []Project
	var skipped []string
	for _, e := range entries {
		files := configFiles(e.ConfigFiles)
		if len(files) == 0 {
			continue
		}
		proj, err := effectiveProject(ctx, r, files)
		if err != nil {
			skipped = append(skipped, files[0])
			continue
		}
		if e.Name != "" {
			proj.Name = e.Name
		}
		projects = append(projects, proj)
	}
	sort.Strings(skipped) // stable evidence across runs
	return projects, skipped, nil
}

// effectiveProject returns the project as docker composes it from all of its
// files, by asking `docker compose config`.
//
// Reading one file gives a wrong answer. Compose appends port mappings across
// files, so a base file that binds redis to loopback and an override that
// publishes it leave it published on every interface. `config` also
// interpolates, so a `${REDIS_PORT}:6379` mapping resolves as it will at run
// time.
func effectiveProject(ctx context.Context, r platform.CommandRunner, files []string) (Project, error) {
	argv := make([]string, 0, len(files)*2+2)
	argv = append(argv, "compose")
	for _, f := range files {
		argv = append(argv, "-f", f)
	}
	argv = append(argv, "config")

	merged, err := r.Run(ctx, "docker", argv...)
	if err == nil {
		proj, perr := Parse(files[0], merged)
		// Every file, because a fix has to find the one that decides a setting.
		proj.Files = files
		if perr == nil {
			withRawEnvironment(ctx, r, &proj, argv)
		}
		return proj, perr
	}

	// docker would not answer: an unset variable a mapping demands, or a
	// compose too old for the flags. A single file is the whole project apart
	// from interpolation, so read it directly. With several, the merge cannot be
	// guessed, and the caller reports the project as not covered.
	if len(files) == 1 {
		proj, perr := ParseFile(files[0])
		proj.Files = files
		return proj, perr
	}
	return Project{}, fmt.Errorf("cannot resolve the merged configuration of %s: %w",
		strings.Join(files, ", "), err)
}

// configFiles splits docker's comma-separated ConfigFiles field. The order is
// the merge order, which `-f` has to repeat.
func configFiles(s string) []string {
	var out []string
	for _, f := range strings.Split(s, ",") {
		if f = strings.TrimSpace(f); f != "" {
			out = append(out, f)
		}
	}
	return out
}

// withRawEnvironment reads the project again with --no-interpolate and keeps
// each service's environment and env_file as the files write them.
//
// The merged config substitutes ${VAR} from .env and inlines every env_file into
// environment, so a password that is not in the compose file would look
// hardcoded there. A compose too old for --no-interpolate leaves the project as
// it was.
func withRawEnvironment(ctx context.Context, r platform.CommandRunner, proj *Project, argv []string) {
	rawArgv := append(slices.Clone(argv), "--no-interpolate")
	out, err := r.Run(ctx, "docker", rawArgv...)
	if err != nil {
		return
	}
	raw, err := Parse(proj.File, out)
	if err != nil {
		return
	}
	for name, svc := range proj.Services {
		rs, ok := raw.Services[name]
		if !ok {
			continue
		}
		svc.RawEnvironment = rs.Environment
		if svc.RawEnvironment == nil {
			svc.RawEnvironment = Environment{}
		}
		if len(svc.EnvFile) == 0 {
			svc.EnvFile = rs.EnvFile
		}
		proj.Services[name] = svc
	}
}
