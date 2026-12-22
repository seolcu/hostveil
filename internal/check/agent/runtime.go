package agent

import (
	"os"

	"github.com/seolcu/hostveil/internal/model"
)

// ConfigFormat is how a runtime encodes its config file.
type ConfigFormat int

const (
	// FormatJSON5 is JSON plus comments and trailing commas.
	FormatJSON5 ConfigFormat = iota
	// FormatYAML is plain YAML.
	FormatYAML
)

// ModeRule declares the strictest acceptable permission for one path, relative to
// the owning user's home. A path is flagged when perm &^ Max != 0.
//
// Secret marks a path that holds raw credentials: the finding is
// agent.secret-exposed, and a file fires only if its contents look like
// credentials.
type ModeRule struct {
	Rel    string
	Max    os.FileMode
	Dir    bool
	Secret bool
}

// DangerRule is one config key whose value names a known-dangerous setting. Rules
// sharing an ID are reported as one finding. Bad is compared with the value
// rendered as a string.
//
// Good lists the safe values, most preferred first. Empty means the right value
// is unknown and the finding is Manual. Two entries mean the operator has to
// choose, so the finding is Review.
//
// Unset is the value the runtime assumes when the key or the whole config is
// absent. Leave it empty when absence is safe or undocumented.
type DangerRule struct {
	ID       string
	Key      string
	Bad      []string
	Good     []any
	Unset    string
	Sev      model.Severity
	Title    string
	Desc     string
	HowToFix string
}

// GatewayDesc describes a runtime's network surface.
type GatewayDesc struct {
	DefaultPort int    // used when PortKey is absent or unset
	PortKey     string // "" when the port is not configurable
	BindKey     string

	// BindDefault is the documented bind when BindKey is absent, or empty when
	// the default is unknown.
	BindDefault string

	// LoopbackOnly are bind values that mean "not reachable from the network".
	LoopbackOnly []string

	AuthKey string
	// AuthDisabled are auth values that mean "no authentication". Include ""
	// only when an unset key means open.
	AuthDisabled []string

	// ProcNames are the program names ss may report for this gateway.
	ProcNames []string

	// ListenerOnly is for a gateway whose bind is a command-line flag, so only
	// the observed listener shows it. It is attributed by process name, so every
	// name in ProcNames must be the runtime's own binary (see matchListener).
	ListenerOnly bool
}

// Runtime describes one self-hosted AI agent runtime as data.
type Runtime struct {
	Name    string // short lowercase name, used in Service; never in a finding ID
	Display string

	// Markers are home-relative paths whose existence means the runtime is
	// installed for that user.
	Markers []string

	Config string // home-relative
	Format ConfigFormat

	// EnvFile is a home-relative KEY=value file, "" when the runtime has none.
	EnvFile string

	// EnvOverrides maps a dotted config key to the environment variable that
	// overrides it.
	EnvOverrides map[string]string

	Modes   []ModeRule
	Gateway GatewayDesc
	Danger  []DangerRule
}

// DefaultRuntimes is the shipped registry. Every path, key and default mirrors
// upstream documentation. Tests in internal/docs and internal/fix read it.
func DefaultRuntimes() []Runtime {
	return []Runtime{
		{
			Name:    "openclaw",
			Display: "OpenClaw",
			Markers: []string{".openclaw"},
			Config:  ".openclaw/openclaw.json",
			Format:  FormatJSON5,
			Modes: []ModeRule{
				{Rel: ".openclaw/openclaw.json", Max: 0o600},
				{Rel: ".openclaw/credentials", Max: 0o700, Dir: true, Secret: true},
				{Rel: ".openclaw/state", Max: 0o700, Dir: true},
			},
			Gateway: GatewayDesc{
				DefaultPort: 18789,
				PortKey:     "gateway.port",
				BindKey:     "gateway.bind",
				BindDefault: "loopback",
				// "auto" and "tailnet" are treated as exposed so the auth check
				// still applies.
				LoopbackOnly: []string{"loopback"},
				AuthKey:      "gateway.auth.mode",
				// OpenClaw fails closed when gateway.auth.mode is unset.
				AuthDisabled: []string{"none"},
				// ss reports at most fifteen characters, so
				// "openclaw-gateway" is truncated.
				ProcNames: []string{"openclaw", "openclaw-gatewa", "node"},
			},
			Danger: []DangerRule{
				{
					ID: "agent.exec-unrestricted", Key: "tools.exec.security", Bad: []string{"full"},
					Good:     []any{"deny", "ask"},
					Sev:      model.SeverityHigh,
					Title:    "Agent can run shell commands without approval",
					Desc:     "The agent is allowed to execute shell commands on this host with no approval step. Anything that can steer the agent (a malicious web page it reads, a poisoned document, a message from an untrusted contact) can run commands as the user it runs as.",
					HowToFix: "Set `tools.exec.security` to `deny` (or `ask`) and `tools.exec.ask` to `always`, so command execution requires an explicit approval.",
				},
				{
					ID: "agent.exec-unrestricted", Key: "tools.exec.ask", Bad: []string{"off"},
					Good:     []any{"always"},
					Sev:      model.SeverityHigh,
					Title:    "Agent can run shell commands without approval",
					Desc:     "The agent is allowed to execute shell commands on this host with no approval step. Anything that can steer the agent (a malicious web page it reads, a poisoned document, a message from an untrusted contact) can run commands as the user it runs as.",
					HowToFix: "Set `tools.exec.ask` to `always` so command execution requires an explicit approval.",
				},
				{
					ID: "agent.elevated-enabled", Key: "tools.elevated.enabled", Bad: []string{"true"},
					Good:     []any{false},
					Sev:      model.SeverityHigh,
					Title:    "Agent is permitted to run elevated commands",
					Desc:     "Elevated mode is the documented escape hatch out of the agent's sandbox and onto the host. Combined with any path by which an attacker can influence the agent's input, it turns prompt injection into host compromise.",
					HowToFix: "Set `tools.elevated.enabled` to `false`. If some workflow needs it, restrict `tools.elevated.allowFrom` to a single trusted channel.",
				},
				{
					ID: "agent.sandbox-off", Key: "agents.defaults.sandbox.mode", Bad: []string{"off"},
					// docs.openclaw.ai/gateway/config-agents/sandbox: non-main
					// leaves the operator's own session on the host and
					// sandboxes group and channel sessions.
					Good:     []any{"non-main", "all"},
					Sev:      model.SeverityHigh,
					Title:    "Agent tools run unsandboxed on the host",
					Desc:     "With the sandbox off, the agent's tools run directly on the gateway host with no isolated container, so a tool call that goes wrong reaches your real filesystem and network.",
					HowToFix: "Enable the sandbox (`agents.defaults.sandbox.mode`) and keep `workspaceAccess` at `none` or `ro` unless the agent needs to write.",
				},
				{
					ID: "agent.control-ui-insecure", Key: "gateway.controlUi.allowInsecureAuth", Bad: []string{"true"},
					Good:     []any{false},
					Sev:      model.SeverityHigh,
					Title:    "Agent control UI has its auth safeguards disabled",
					Desc:     "The control UI drives the agent. With its authentication safeguards switched off, anyone who can reach the UI (including anything running locally on this host) can operate the agent.",
					HowToFix: "Remove `gateway.controlUi.allowInsecureAuth` (and `dangerouslyDisableDeviceAuth`) from the config and reach the UI over an SSH tunnel or a tailnet instead.",
				},
				{
					ID: "agent.control-ui-insecure", Key: "gateway.controlUi.dangerouslyDisableDeviceAuth", Bad: []string{"true"},
					Good:     []any{false},
					Sev:      model.SeverityHigh,
					Title:    "Agent control UI has its auth safeguards disabled",
					Desc:     "Device-identity checks are what stop an unknown client from pairing with the gateway. Disabled, any client that reaches the UI can act as an approved device.",
					HowToFix: "Remove `gateway.controlUi.dangerouslyDisableDeviceAuth` from the config and reach the UI over an SSH tunnel or a tailnet instead.",
				},
				{
					ID: "agent.ssrf-private-network", Key: "browser.ssrfPolicy.dangerouslyAllowPrivateNetwork", Bad: []string{"true"},
					Good:     []any{false},
					Sev:      model.SeverityMedium,
					Title:    "Agent browser may reach private network addresses",
					Desc:     "The agent's browser is permitted to fetch private and link-local addresses, so a page it visits can steer it into your LAN or a cloud metadata endpoint and read back the response; a server-side request forgery with an LLM driving it.",
					HowToFix: "Remove `browser.ssrfPolicy.dangerouslyAllowPrivateNetwork` so the default private-network block applies.",
				},
			},
		},
		{
			Name:    "hermes",
			Display: "Hermes Agent",
			Markers: []string{".hermes"},
			Config:  ".hermes/config.yaml",
			Format:  FormatYAML,
			EnvFile: ".hermes/.env",
			EnvOverrides: map[string]string{
				"dashboard.host":          "HERMES_DASHBOARD_HOST",
				"dashboard.auth.username": "HERMES_DASHBOARD_BASIC_AUTH_USERNAME",
			},
			Modes: []ModeRule{
				{Rel: ".hermes/config.yaml", Max: 0o600},
				{Rel: ".hermes/.env", Max: 0o600, Secret: true},
			},
			Gateway: GatewayDesc{
				DefaultPort: 9119,
				BindKey:     "dashboard.host",
				// The dashboard binds 0.0.0.0 in the container image, and the
				// native default is not documented.
				BindDefault:  "",
				LoopbackOnly: []string{"127.0.0.1", "localhost", "::1"},
				AuthKey:      "dashboard.auth.username",
				// An unset username on a non-loopback bind means open.
				AuthDisabled: []string{""},
				ProcNames:    []string{"hermes", "uvicorn", "python", "python3"},
			},
		},
		{
			Name:    "goose",
			Display: "Goose",
			// Created by `goose configure` and shared with the desktop app.
			Markers: []string{".config/goose"},
			Config:  ".config/goose/config.yaml",
			Format:  FormatYAML,
			Modes: []ModeRule{
				// The keyring fallback: without a desktop keyring service Goose
				// writes API keys here in plain text, with mode 0600.
				{Rel: ".config/goose/secrets.yaml", Max: 0o600, Secret: true},
			},
			Gateway: GatewayDesc{
				// `goose web` takes --host and --port on its command line and
				// writes neither to config.yaml. goosed is the desktop app's
				// server.
				ProcNames:    []string{"goose", "goosed"},
				ListenerOnly: true,
			},
			Danger: []DangerRule{
				{
					ID: "agent.exec-unrestricted", Key: "GOOSE_MODE", Bad: []string{"auto"},
					// The documented default.
					Unset: "auto",
					Good:  []any{"approve", "smart_approve"},
					Sev:   model.SeverityHigh,
					Title: "Agent can run shell commands without approval",
					Desc: "Goose is in `auto` mode, which approves every tool call (shell commands and file edits included) without asking. It is also what Goose does when `GOOSE_MODE` is not set at all. " +
						"Anything that can steer the agent (a malicious web page it reads, a poisoned document, an instruction hidden in a repository it opens) can run commands as the user it runs as. " +
						"A `GOOSE_MODE` environment variable overrides this file and is not something Hostveil can see.",
					HowToFix: "Set `GOOSE_MODE: approve` (ask before every tool call) or `GOOSE_MODE: smart_approve` (ask only for the ones judged risky) in ~/.config/goose/config.yaml, and make sure no `GOOSE_MODE=auto` is exported where Goose is started.",
				},
			},
		},
	}
}
