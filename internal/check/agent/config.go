package agent

import (
	"encoding/json"
	"fmt"
	"sort"
	"strconv"
	"strings"

	"gopkg.in/yaml.v3"

	"github.com/seolcu/hostveil/internal/json5"
	"github.com/seolcu/hostveil/internal/model"
	"github.com/seolcu/hostveil/internal/platform"
	"github.com/seolcu/hostveil/internal/secretkey"
)

// decodeConfig parses a runtime config into a generic tree. The JSON5 parser is
// shared with the fix that edits these files, so both read a key the same way.
func decodeConfig(b []byte, format ConfigFormat) (map[string]any, error) {
	if format == FormatYAML {
		var m map[string]any
		if err := yaml.Unmarshal(b, &m); err != nil {
			return nil, fmt.Errorf("parsing YAML config: %w", err)
		}
		return m, nil
	}
	return json5.Decode(b)
}

// yamlSecretKeys is loadEnvFile's secret test for a YAML secrets file, Goose's
// `OPENAI_API_KEY: sk-...` keyring fallback. Only top-level strings are looked at.
func yamlSecretKeys(path string) ([]string, error) {
	b, err := platform.ReadFileNoFollow(path, maxAgentFileBytes)
	if err != nil {
		return nil, err
	}
	var m map[string]any
	if err := yaml.Unmarshal(b, &m); err != nil {
		return nil, fmt.Errorf("parsing YAML secrets: %w", err)
	}
	var keys []string
	for k, v := range m {
		s, ok := v.(string)
		if ok && secretkey.Matches(k) && secretkey.LooksLiteral(s) {
			keys = append(keys, k)
		}
	}
	sort.Strings(keys)
	return keys, nil
}

// remediation derives the remediation kind and the values to write from the
// rules that tripped. A rule with no safe value is Manual, one with two safe
// values is Review, and otherwise the finding is Auto.
//
// The values travel as evidence because internal/fix does not import this
// package. Each is a JSON literal, so false and "deny" stay distinguishable.
//
// A runtime whose config is not JSON5 gets no values: an environment variable,
// systemd unit or docker flag can override its file, and the key is often absent,
// which a replace-only editor cannot write. See fix.Default.
func remediation(rt Runtime, rules []DangerRule) (model.RemediationKind, string, string) {
	if rt.Format != FormatJSON5 {
		return model.RemediationManual, "", ""
	}
	choice := false
	for _, r := range rules {
		if len(r.Good) == 0 {
			return model.RemediationManual, "", ""
		}
		if len(r.Good) > 1 {
			choice = true
		}
	}

	primary := make([]string, 0, len(rules))
	alt := make([]string, 0, len(rules))
	for _, r := range rules {
		primary = append(primary, assignment(r.Key, r.Good[0]))
		if len(r.Good) > 1 {
			alt = append(alt, assignment(r.Key, r.Good[1]))
		} else {
			alt = append(alt, assignment(r.Key, r.Good[0]))
		}
	}
	if !choice {
		return model.RemediationAuto, strings.Join(primary, model.EvidenceSeparator), ""
	}
	return model.RemediationReview,
		strings.Join(primary, model.EvidenceSeparator),
		strings.Join(alt, model.EvidenceSeparator)
}

// assignment renders one key=value pair for the "set" evidence, with the
// value as a JSON literal so the fix knows whether to write false or "false".
func assignment(key string, v any) string {
	b, err := json.Marshal(v)
	if err != nil {
		// Unreachable: every value in the table is a string or a bool.
		return key + "=?"
	}
	return key + "=" + string(b)
}

// lookup walks a dotted key path ("gateway.auth.mode") through a decoded
// config tree.
func lookup(m map[string]any, dotted string) (any, bool) {
	if m == nil || dotted == "" {
		return nil, false
	}
	var cur any = m
	for _, part := range strings.Split(dotted, ".") {
		node, ok := cur.(map[string]any)
		if !ok {
			return nil, false
		}
		v, ok := node[part]
		if !ok {
			return nil, false
		}
		cur = v
	}
	return cur, true
}

// scalar renders a config value as the string DangerRule.Bad is compared with.
func scalar(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return t
	case bool:
		return strconv.FormatBool(t)
	case int:
		return strconv.Itoa(t)
	case float64:
		return strconv.FormatFloat(t, 'f', -1, 64)
	default:
		return fmt.Sprint(v)
	}
}

// lookupString resolves a dotted config key to a string, "" when absent.
func lookupString(m map[string]any, dotted string) string {
	v, ok := lookup(m, dotted)
	if !ok {
		return ""
	}
	return scalar(v)
}

// envFile is what a runtime's KEY=value file contains. Values holds only the
// keys the caller declared safe to read, because a credential must never reach a
// Finding.
type envFile struct {
	Values map[string]string
	// SecretKeys are the credential-named keys carrying a literal value,
	// sorted. Names only, never values.
	SecretKeys []string
}

// maxAgentFileBytes bounds every read under a user's home. Real configs are a few
// hundred kilobytes at most.
const maxAgentFileBytes = 1 << 20

// loadEnvFile parses a KEY=value file. safeKeys names the variables whose values
// the caller needs.
func loadEnvFile(path string, safeKeys []string) (envFile, error) {
	b, err := platform.ReadFileNoFollow(path, maxAgentFileBytes)
	if err != nil {
		return envFile{}, err
	}
	safe := make(map[string]bool, len(safeKeys))
	for _, k := range safeKeys {
		safe[k] = true
	}

	ef := envFile{Values: map[string]string{}}
	for _, line := range strings.Split(string(b), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		line = strings.TrimPrefix(line, "export ")
		k, v, ok := strings.Cut(line, "=")
		if !ok {
			continue
		}
		k = strings.TrimSpace(k)
		if k == "" {
			continue
		}
		v = strings.Trim(strings.TrimSpace(v), `"'`)

		if safe[k] {
			ef.Values[k] = v
		}
		if secretkey.Matches(k) && secretkey.LooksLiteral(v) {
			ef.SecretKeys = append(ef.SecretKeys, k)
		}
	}
	sort.Strings(ef.SecretKeys) // stable evidence across runs
	return ef, nil
}
