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
		"OpenClaw needs Docker on this host for the sandbox and downloads its image the first "+
			"time. Tools that use the host's files, network or devices stop working. With \"all\", "+
			"this includes your own direct chat with the agent.",
		""))
	gateway := "After the gateway restarts, other devices such as your laptop or phone can no " +
		"longer connect to it directly. Use an SSH tunnel or Tailscale Serve instead."
	r.Register("agent.gateway-exposed", riskyAgentKey(gateway, "a restart of the OpenClaw gateway"))
	r.Register("agent.auth-disabled", riskyAgentKey(gateway+" The gateway still has no login. "+
		"OpenClaw treats that as normal when only this host can connect, so Hostveil stops reporting "+
		"it.",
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
			fx.Actions[i].Warning = warning + " " + canRollBack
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
	"agent.exec-unrestricted": "The agent can no longer run a shell command without your " +
		"approval. If this sets a value to `deny`, it cannot run any.",
	"agent.elevated-enabled": "The agent can no longer leave its sandbox to run commands directly " +
		"on this host.",
	"agent.control-ui-insecure": "The control UI checks again who is connecting.",
	"agent.ssrf-private-network": "The agent's browser can no longer open addresses inside your " +
		"private network.",
	"agent.sandbox-off": "Tools run in a container for every session except your own direct chat. " +
		"If a message from a group or a stranger tricks the agent, its tools act inside the " +
		"container and not on the host.",
	"agent.gateway-exposed": loopbackGatewayBenefit,
	"agent.auth-disabled":   loopbackGatewayBenefit,
}

const loopbackGatewayBenefit = "Only programs on this host can connect to the gateway. You can " +
	"still use it from elsewhere through an SSH tunnel."

var agentAltBenefit = map[string]string{
	"agent.exec-unrestricted": "The agent can run only commands that are on OpenClaw's allowlist or " +
		"that you approve.",
	"agent.sandbox-off": "Tools run in a container for every session, including your own direct " +
		"chat.",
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
