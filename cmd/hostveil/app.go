package main

import (
	"os"
	"path/filepath"

	"github.com/seolcu/hostveil/internal/ai"
	"github.com/seolcu/hostveil/internal/check"
	accountscheck "github.com/seolcu/hostveil/internal/check/accounts"
	agentcheck "github.com/seolcu/hostveil/internal/check/agent"
	backupcheck "github.com/seolcu/hostveil/internal/check/backup"
	composecheck "github.com/seolcu/hostveil/internal/check/compose"
	cvecheck "github.com/seolcu/hostveil/internal/check/cve"
	dockerdcheck "github.com/seolcu/hostveil/internal/check/dockerd"
	filepermscheck "github.com/seolcu/hostveil/internal/check/fileperms"
	firewallcheck "github.com/seolcu/hostveil/internal/check/firewall"
	forensiccheck "github.com/seolcu/hostveil/internal/check/forensic"
	kubecheck "github.com/seolcu/hostveil/internal/check/kube"
	portscheck "github.com/seolcu/hostveil/internal/check/ports"
	proxmoxcheck "github.com/seolcu/hostveil/internal/check/proxmox"
	proxycheck "github.com/seolcu/hostveil/internal/check/proxy"
	sshcheck "github.com/seolcu/hostveil/internal/check/ssh"
	sysctlcheck "github.com/seolcu/hostveil/internal/check/sysctl"
	systemdcheck "github.com/seolcu/hostveil/internal/check/systemd"
	updatescheck "github.com/seolcu/hostveil/internal/check/updates"
	"github.com/seolcu/hostveil/internal/core"
	"github.com/seolcu/hostveil/internal/fix"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/resultcache"
)

// buildEngine constructs the engine every subcommand goes through, with every
// checker and the default fix registry.
func buildEngine() *core.Engine { return buildEngineWithAI(false) }

// buildEngineWithAI is buildEngine with the optional, advisory-only local
// AI provider (Ollama) wired in when useAI is set.
func buildEngineWithAI(useAI bool) *core.Engine {
	cfg := core.Config{
		Registry: buildRegistry(),
		Fixes:    fix.Default(),
		Runner:   debugRunner(),
		Version:  version,
		OptIn:    withDomains,
	}
	if useAI {
		cfg.AI = ai.FromEnv()
	}
	return core.New(cfg)
}

// buildRegistry lists every checker. Registry.Run writes its results by registry
// index, so this order is the order of Report.Domains and of the CLI's per-domain
// status block. It must match model.AllSources
// (TestCheckerRegistrationMatchesSourceOrder).
func buildRegistry() *check.Registry {
	return check.NewRegistry(
		composecheck.New(),
		sshcheck.New(),
		firewallcheck.New(),
		updatescheck.New(),
		cvecheck.NewCached(resultcache.New(filepath.Join(stateDir(), "cache", "cve"), 64, 64<<20)),
		portscheck.New(),
		accountscheck.New(),
		filepermscheck.New(),
		agentcheck.New(),
		sysctlcheck.New(),
		dockerdcheck.New(),
		systemdcheck.New(),
		proxycheck.New(),
		proxmoxcheck.New(),
		kubecheck.New(),
		forensiccheck.New(),
		backupcheck.New(),
	)
}

// debugRunner returns a tracing runner when HOSTVEIL_DEBUG is set, and nil
// otherwise, which leaves core.New to pick its default. The trace goes to stderr
// so `--json` and redirected output are unchanged.
func debugRunner() platform.CommandRunner {
	if os.Getenv("HOSTVEIL_DEBUG") == "" {
		return nil
	}
	return platform.NewTraceRunner(platform.DefaultRunner{}, os.Stderr)
}
