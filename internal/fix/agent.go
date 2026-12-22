package fix

import (
	"encoding/json"
	"fmt"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/json5"
	"github.com/seolcu/hostveil/internal/model"
)

// registerAgent wires the agent-runtime fixes into the registry. Exact IDs
// only: a glob would claim findings nobody has reviewed a fix for.
func registerAgent(r *Registry) {
	for _, id := range []string{
		"agent.config-perms",
		"agent.secret-exposed",
	} {
		r.Register(id, buildTightenMode)
	}
	for _, id := range []string{
		"agent.exec-unrestricted",
		"agent.elevated-enabled",
		"agent.control-ui-insecure",
		"agent.ssrf-private-network",
	} {
		r.Register(id, buildAgentConfigKey)
	}
	r.Register("agent.sandbox-off", riskyAgentKey(
		"Sandboxed tools run in a container, so OpenClaw needs Docker on this host and pulls a sandbox image the "+
			"first time; tools that relied on reaching the host's own files, network or devices stop being able "+
			"to. \"all\" also moves your own direct chat into the sandbox.",
		""))
	gateway := "Once the gateway restarts it listens on loopback only, so every client that reached it over the " +
		"network (your laptop, a phone app, another machine's integration) loses it until you reach it over " +
		"an SSH tunnel or a tailnet."
	r.Register("agent.gateway-exposed", riskyAgentKey(gateway, "a restart of the OpenClaw gateway"))
	r.Register("agent.auth-disabled", riskyAgentKey(gateway+" Without network exposure, no authentication is the "+
		"single-user default OpenClaw treats as legitimate, which is what clears this finding.",
		"a restart of the OpenClaw gateway"))
}

// riskyAgentKey wraps buildAgentConfigKey for the edits that can cut someone
// off: it adds the Warning, the restart the gateway needs to read its config,
// and IndividualOnly.
func riskyAgentKey(warning, takesEffectOn string) Builder {
	return func(f model.Finding) (Fix, error) {
		fx, err := buildAgentConfigKey(f)
		if err != nil {
			return Fix{}, err
		}
		for i := range fx.Actions {
			fx.Actions[i].Warning = warning + " The edit has a checkpoint and rolls back exactly."
			fx.Actions[i].TakesEffectOn = takesEffectOn
		}
		fx.Kind = model.RemediationReview
		fx.IndividualOnly = true
		return fx, nil
	}
}

// agentBenefit and agentAltBenefit say what each config-key fix gets the
// operator, for the first and second alternative.
var agentBenefit = map[string]string{
	"agent.exec-unrestricted": "Stops the agent executing shell commands at all without an explicit " +
		"human decision each time; closes the most direct path from \"the agent was tricked by its " +
		"input\" to \"a shell command ran on this host.\"",
	"agent.elevated-enabled": "Stops the agent running with elevated or administrative privileges by " +
		"default, so a prompt-injected or misused tool call can't act with more authority than the " +
		"task ever needed.",
	"agent.control-ui-insecure": "Closes the agent's control UI to unauthenticated access, so reaching " +
		"it requires being someone the operator let in.",
	"agent.ssrf-private-network": "Stops the agent's own tool calls reaching internal or private " +
		"network addresses on the operator's behalf; closes the classic SSRF pivot from \"the agent " +
		"fetched a URL\" to \"the agent probed the internal network.\"",
	"agent.sandbox-off": "Every session except your own direct chat runs its tools in a container, " +
		"so a prompt injected through a group, a channel or a message from a stranger reaches a sandbox instead " +
		"of your real filesystem.",
	"agent.gateway-exposed": loopbackGatewayBenefit,
	"agent.auth-disabled":   loopbackGatewayBenefit,
}

const loopbackGatewayBenefit = "Nothing on the network can drive the agent any more; only processes " +
	"on this host, and you through a tunnel, can reach it."

var agentAltBenefit = map[string]string{
	"agent.exec-unrestricted": "Keeps the agent able to run commands, but only after a human is asked " +
		"first; still stops an unattended compromise from acting through it.",
	"agent.sandbox-off": "Every session, your own included, runs its tools in a container: the " +
		"strongest setting, at the cost of your direct chat losing the host too.",
}

// buildAgentConfigKey rewrites the config keys the checker named. Evidence
// "config" is the file, "set" the assignments that settle the finding, and
// "set-alt" an independent alternative. A finding without "set" is an error:
// the safe values live in the checker, and Hostveil must not guess one here.
func buildAgentConfigKey(f model.Finding) (Fix, error) {
	path := f.Evidence["config"]
	if path == "" {
		return Fix{}, fmt.Errorf("finding %s carries no 'config' evidence, so there is no file to edit", f.ID)
	}
	primary, err := agentAssignments(f, "set")
	if err != nil {
		return Fix{}, err
	}

	root := f.Evidence["root"]
	if root == "" {
		root = pathRoot(path) // compatibility for findings built by older callers
	}
	actions := []Action{agentEditAction(root, path, agentBenefit[f.ID], primary)}
	kind := model.RemediationAuto
	if f.Evidence["set-alt"] != "" {
		alt, err := agentAssignments(f, "set-alt")
		if err != nil {
			return Fix{}, err
		}
		actions = append(actions, agentEditAction(root, path, agentAltBenefit[f.ID], alt))
		kind = model.RemediationReview
	}

	return Fix{
		Label:   "Correct " + strings.Join(keysOfAssignments(primary), ", ") + " in " + path,
		Kind:    kind,
		Actions: actions,
	}, nil
}

// agentEditAction is one alternative: set every named key to its value in the
// runtime's config, preserving the rest of the file byte for byte.
func agentEditAction(root, path, benefit string, as []assignment) Action {
	return Action{
		Label:   "Set " + strings.Join(renderAssignments(as), ", "),
		Benefit: benefit,
		Kind:    ActionEdit,
		Path:    path,
		// The account owns every component of the path. See Action.NoFollow.
		NoFollow: true,
		SafeRoot: root,
		// No VerifyCmd: neither runtime ships a config validator.
		// json5.Doc.Bytes re-parses its output and refuses it unless exactly
		// these keys changed.
		Transform: func(in []byte) ([]byte, error) {
			doc, err := json5.Load(in)
			if err != nil {
				return nil, fmt.Errorf("reading %s: %w", path, err)
			}
			for _, a := range as {
				if !doc.Has(a.key) {
					// The file changed after the scan, so the edit would be aimed
					// at a config the operator has not seen.
					return nil, fmt.Errorf("%s no longer sets %s; re-scan before fixing", path, a.key)
				}
				if err := doc.Set(a.key, a.value); err != nil {
					return nil, err
				}
			}
			return doc.Bytes()
		},
	}
}

func pathRoot(path string) string {
	// Agent findings carry an absolute config path below <home>/.openclaw or
	// <home>/.hermes. The runtime directory is the first component controlled
	// by that account; its parent is the trusted home root.
	return filepath.Dir(filepath.Dir(path))
}

// assignment is one key and the value it should take.
type assignment struct {
	key   string
	value any
}

// agentAssignments parses one evidence field into assignments. Each value is a
// JSON literal, which keeps `false` distinguishable from `"false"`.
func agentAssignments(f model.Finding, field string) ([]assignment, error) {
	raw := f.Evidence[field]
	if raw == "" {
		return nil, fmt.Errorf("finding %s carries no %q evidence, so there is no value to write", f.ID, field)
	}
	var out []assignment
	for _, pair := range strings.Split(raw, model.EvidenceSeparator) {
		pair = strings.TrimSpace(pair)
		if pair == "" {
			continue
		}
		k, lit, ok := strings.Cut(pair, "=")
		if !ok || k == "" || lit == "" {
			return nil, fmt.Errorf("finding %s has malformed %q evidence %q", f.ID, field, raw)
		}
		var v any
		if err := json.Unmarshal([]byte(lit), &v); err != nil {
			return nil, fmt.Errorf("finding %s has a %q value that is not a JSON literal: %q", f.ID, field, lit)
		}
		out = append(out, assignment{key: k, value: v})
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("finding %s has empty %q evidence", f.ID, field)
	}
	return out, nil
}

func keysOfAssignments(as []assignment) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		out = append(out, a.key)
	}
	return out
}

// renderAssignments spells each pair the way it will appear in the file, so the
// action label and the diff agree.
func renderAssignments(as []assignment) []string {
	out := make([]string, 0, len(as))
	for _, a := range as {
		b, err := json.Marshal(a.value)
		if err != nil {
			out = append(out, a.key)
			continue
		}
		out = append(out, a.key+" to "+string(b))
	}
	return out
}
