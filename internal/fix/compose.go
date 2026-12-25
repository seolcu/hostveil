package fix

import (
	"fmt"
	"strings"
	"time"

	"github.com/seolcu/hostveil/internal/compose"
	"github.com/seolcu/hostveil/internal/model"
)

// registerCompose wires the compose-domain fixes into the registry.
func registerCompose(r *Registry) {
	r.Register("compose.ds006", buildAddNoNewPrivileges)
	r.Register("compose.ds008", buildAddRestart)
	r.Register("compose.ds010", buildSetMemLimit)
	r.Register("compose.ds018", buildBindLoopback)
	r.Register("compose.ds019", buildBindLoopback)
	r.Register("compose.dr002", buildBindLoopback)
	// Exact ID, never "cve.*": the glob would also match per-CVE findings,
	// which the registry declines.
	r.Register("cve.outdated-image", buildRepullImage)
}

// composeEdit builds an edit action for a compose file. A container keeps its
// old configuration until it is recreated, so every one carries TakesEffectOn.
func composeEdit(path, label, benefit, warning, service string, mutate func(*compose.Doc) error) Action {
	return Action{
		Label:         label,
		Benefit:       benefit,
		Warning:       warning,
		Kind:          ActionEdit,
		Path:          path,
		TakesEffectOn: "`docker compose up -d " + service + "`",
		recreate:      service,
		Transform: func(in []byte) ([]byte, error) {
			doc, err := compose.Load(in)
			if err != nil {
				return nil, err
			}
			if err := mutate(doc); err != nil {
				return nil, err
			}
			return doc.Bytes()
		},
	}
}

// composeFiles is every config file the project is composed from, in the order
// docker applies them. Metadata "file" holds only the first of them.
func composeFiles(f model.Finding) ([]string, error) {
	if list := f.Metadata["files"]; list != "" {
		return strings.Split(list, model.PathListSeparator), nil
	}
	if path := f.Metadata["file"]; path != "" {
		return []string{path}, nil
	}
	return nil, fmt.Errorf("finding %s does not name a Compose file; scan again before fixing", f.ID)
}

// composeArgv is `docker compose -f <each file> <args>`.
func composeArgv(files []string, args ...string) []string {
	argv := []string{"docker", "compose"}
	for _, file := range files {
		argv = append(argv, "-f", file)
	}
	return append(argv, args...)
}

// composeServiceName is the service as its compose file names it.
func composeServiceName(f model.Finding) string {
	if svc := f.Metadata["service"]; svc != "" {
		return svc
	}
	return f.Service
}

// composeScalarTarget is the file to edit when adding or replacing a scalar
// key: security_opt, restart, mem_limit. Compose resolves scalars last-wins, so
// it is the last file defining the service.
func composeScalarTarget(f model.Finding) (string, error) {
	files, err := composeFiles(f)
	if err != nil {
		return "", err
	}
	if len(files) == 1 {
		return files[0], nil
	}
	svc := composeServiceName(f)
	for i := len(files) - 1; i >= 0; i-- {
		proj, err := compose.ParseFile(files[i])
		if err != nil {
			continue // a file this scan could not read decides nothing it can prove
		}
		if _, ok := proj.Services[svc]; ok {
			return files[i], nil
		}
	}
	return "", fmt.Errorf("finding %s: none of the %d Compose files of this project defines %s, so "+
		"there is no file to edit",
		f.ID, len(files), svc)
}

// composePortTarget is the file to edit when rebinding a published port. Compose
// appends port mappings across files, so a wide binding in any one file exposes
// the service however the others bind it. When several files publish it wide,
// rewriting one changes nothing, and the fix is declined.
func composePortTarget(f model.Finding, port string) (string, error) {
	files, err := composeFiles(f)
	if err != nil {
		return "", err
	}
	if len(files) == 1 {
		return files[0], nil
	}
	publishes := composeFilesWhere(files, composeServiceName(f), func(svc compose.Service) bool {
		for _, p := range svc.Ports {
			if p.HostPort == port && p.ExposedOnAllInterfaces() {
				return true
			}
		}
		return false
	})
	switch len(publishes) {
	case 1:
		return publishes[0], nil
	case 0:
		return "", fmt.Errorf("finding %s: port %s comes from a combination of %d Compose files, so "+
			"Hostveil cannot tell which one to edit",
			f.ID, port, len(files))
	default:
		return "", fmt.Errorf("finding %s: port %s is published on every interface by %s; changing "+
			"one file would leave the port open through the others",
			f.ID, port, strings.Join(publishes, " and "))
	}
}

// composeFilesWhere returns the files that define the service in a way has
// accepts. A file that does not parse is skipped.
func composeFilesWhere(files []string, svcName string, has func(compose.Service) bool) []string {
	var out []string
	for _, path := range files {
		proj, err := compose.ParseFile(path)
		if err != nil {
			continue
		}
		if svc, ok := proj.Services[svcName]; ok && has(svc) {
			out = append(out, path)
		}
	}
	return out
}

func buildAddNoNewPrivileges(f model.Finding) (Fix, error) {
	path, err := composeScalarTarget(f)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	return Fix{
		Label: "Add no-new-privileges to " + svc,
		Kind:  model.RemediationAuto,
		Actions: []Action{composeEdit(path, "Add security_opt no-new-privileges:true",
			"A program in this container can no longer gain root through a setuid file.",
			recreateNote(svc), svc,
			func(d *compose.Doc) error { return d.AddSecurityOpt(svc, "no-new-privileges:true") })},
	}, nil
}

func buildAddRestart(f model.Finding) (Fix, error) {
	path, err := composeScalarTarget(f)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	return Fix{
		Label: "Set a restart policy for " + svc,
		Kind:  model.RemediationAuto,
		Actions: []Action{composeEdit(path, "Set restart: unless-stopped",
			"The service starts again on its own after a crash or a reboot.",
			recreateNote(svc), svc,
			func(d *compose.Doc) error { return d.SetScalar(svc, "restart", "unless-stopped") })},
	}, nil
}

// memLimits are the alternatives offered for ds010. Hostveil cannot know what a
// service uses, so it offers starting points. The first must not be the smallest:
// `fix --all --review` applies it unasked, and 512m gets a JVM or a media
// transcoder OOM-killed.
var memLimits = []struct{ value, kind string }{
	{"1g", "most applications"},
	{"512m", "a small service (proxy, exporter, static site)"},
	{"2g", "a database or a Java service"},
}

func buildSetMemLimit(f model.Finding) (Fix, error) {
	path, err := composeScalarTarget(f)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	benefit := "If the container uses more memory than this, it is stopped before other services run " +
		"out."
	warning := "If the limit is too low, the container is killed when it is busy. Start high, watch " +
		"`docker stats`, and lower it later. " + canRollBack + " " + recreateNote(svc)
	actions := make([]Action, 0, len(memLimits))
	for _, m := range memLimits {
		actions = append(actions, composeEdit(path,
			fmt.Sprintf("Limit %s to %s, for %s", svc, m.value, m.kind), benefit, warning, svc,
			func(d *compose.Doc) error { return d.SetScalar(svc, "mem_limit", m.value) }))
	}
	return Fix{
		Label:   "Set a memory limit for " + svc,
		Kind:    model.RemediationReview,
		Actions: actions,
	}, nil
}

// imagePullTimeout bounds an image download. platform.DefaultTimeout kills the
// pull of a large image on a slow link.
const imagePullTimeout = 20 * time.Minute

// buildRepullImage remediates the per-image CVE rollup by re-pulling the image
// the service already asked for. It refuses digest-pinned references, which the
// checker also declares Manual.
//
// applyExec has no working directory, so the compose file is named with -f. That
// also sets the project directory to the file's parent, which keeps relative
// env_file and build paths resolvable.
func buildRepullImage(f model.Finding) (Fix, error) {
	files, err := composeFiles(f)
	if err != nil {
		return Fix{}, err
	}
	// The bare service name: CVE image findings qualify f.Service with the
	// compose project, and `docker compose` wants the name in the file.
	svc := f.Metadata["service"]
	if svc == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a service to update; scan again before "+
			"fixing", f.ID)
	}
	if f.Evidence["reference"] == "digest" {
		return Fix{}, fmt.Errorf("finding %s pins its image by digest, so pulling cannot change it", f.ID)
	}

	pull := composeArgv(files, "pull", svc)
	up := composeArgv(files, "up", "-d", svc)
	fileFlags := strings.Join(files, " -f ")

	return Fix{
		Label: "Update the image for " + svc,
		Kind:  model.RemediationReview,
		Actions: []Action{
			{
				Label: "Pull the new image and recreate " + svc + " now",
				Benefit: "Gets the version the image tag points to now. It may contain the fix for " +
					"this vulnerability, but Hostveil cannot tell in advance.",
				Warning: "The service goes down for a short time and comes back on the new image, " +
					"which can also contain other changes. " + noRollback + " Before you apply it, " +
					"note the current image ID (`docker compose -f " + fileFlags + " images`), so " +
					"you can go back to it.",
				Kind: ActionExec,
				Commands: [][]string{
					pull,
					up,
				},
				Timeout: imagePullTimeout,
			},
			{
				Label: "Download the new image only, and recreate " + svc + " later yourself",
				Benefit: "Downloads the image without touching the running container, so you can " +
					"read the release notes first.",
				Warning: "The container keeps using the old image, and this finding stays, until " +
					"you recreate it. " + noRollback,
				Kind:     ActionExec,
				Commands: [][]string{pull},
				Timeout:  imagePullTimeout,
			},
		},
	}, nil
}

func buildBindLoopback(f model.Finding) (Fix, error) {
	hostPort := f.Evidence["port"]
	if hostPort == "" {
		return Fix{}, fmt.Errorf("finding %s does not name a host port; scan again before fixing", f.ID)
	}
	path, err := composePortTarget(f, hostPort)
	if err != nil {
		return Fix{}, err
	}
	svc := f.Service
	// "Once recreated": the port stays open until then.
	warning := "Only this host can reach " + svc + " after this. To use it from another machine, set " +
		"up an SSH tunnel, a VPN or a reverse proxy. " + recreateNote(svc)
	return Fix{
		Label: fmt.Sprintf("Publish %s port %s on this host only", svc, hostPort),
		Kind:  model.RemediationAuto,
		Actions: []Action{composeEdit(path, "Publish the port on 127.0.0.1",
			"Nobody on the network can connect to this port any more.",
			warning, svc,
			func(d *compose.Doc) error { return d.BindPortLoopback(svc, hostPort) })},
	}, nil
}

// recreateNote is the sentence every compose edit carries, because none of them
// changes anything that is running.
func recreateNote(svc string) string {
	return "The running container does not change until you run `docker compose up -d " + svc + "`."
}
