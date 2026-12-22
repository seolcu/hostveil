// Package secretkey decides whether a configuration key names a credential, and
// whether its value looks like a real one. Findings are shown and saved to disk,
// so a checker matches on the key's name and never records the value.
package secretkey

import "strings"

// Patterns are the substrings that mark a key as naming a credential, matched
// case-insensitively.
var Patterns = []string{
	"password", "passwd", "secret", "api_key", "apikey",
	"token", "private_key", "access_key",
}

// Matches reports whether key names a credential.
func Matches(key string) bool {
	lower := strings.ToLower(key)
	for _, p := range Patterns {
		if strings.Contains(lower, p) {
			return true
		}
	}
	return false
}

// LooksLiteral reports whether a value for a credential-named key looks like a
// real secret. References ("${DB_PASSWORD}", "$$escaped") are the correct way to
// name one, and very short values are placeholders.
func LooksLiteral(value string) bool {
	if value == "" || strings.HasPrefix(value, "$$") {
		return false
	}
	if strings.HasPrefix(value, "${") {
		// ${VAR:-default} and ${VAR-default} write the default into the
		// file, so a literal default is a literal secret.
		if def, ok := substitutionDefault(value); ok {
			return LooksLiteral(def)
		}
		return false
	}
	return len(value) >= 6
}

// substitutionDefault returns the default of a value that is one ${VAR:-x} or
// ${VAR-x}.
func substitutionDefault(value string) (string, bool) {
	if !strings.HasSuffix(value, "}") || strings.Count(value, "${") != 1 {
		return "", false
	}
	inner := value[2 : len(value)-1]
	if i := strings.Index(inner, ":-"); i > 0 {
		return inner[i+2:], true
	}
	if i := strings.Index(inner, "-"); i > 0 && !strings.ContainsAny(inner[:i], ":?+") {
		return inner[i+1:], true
	}
	return "", false
}
