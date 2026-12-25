package diagnostics

import (
	"regexp"
	"strings"
)

var (
	ipv4Pattern = regexp.MustCompile(`\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b`)
	// Any colon-separated run of hex groups. redactIPv6 leaves timestamps, which
	// also match, alone.
	ipv6Pattern  = regexp.MustCompile(`\b(?:[0-9a-fA-F]{0,4}:){2,7}(?:[0-9a-fA-F]{1,4}\b)?`)
	homePattern  = regexp.MustCompile(`/home/[^/\s"']+`)
	usersPattern = regexp.MustCompile(`/Users/[^/\s"']+`)
)

// Redact replaces IP addresses and the account name in home directory paths.
// Loopback and unspecified addresses stay, because they say nothing about the
// host. It is a heuristic with no guarantee.
func Redact(s string) string {
	s = ipv4Pattern.ReplaceAllStringFunc(s, redactIPv4)
	s = ipv6Pattern.ReplaceAllStringFunc(s, redactIPv6)
	s = homePattern.ReplaceAllString(s, "/home/<user>")
	s = usersPattern.ReplaceAllString(s, "/Users/<user>")
	return s
}

func redactIPv4(ip string) string {
	if ip == "127.0.0.1" {
		return ip
	}
	return "<ip>"
}

func redactIPv6(s string) string {
	if s == "::1" || s == "::" {
		return s
	}
	// "15:04:05" and the start of "cafe:bad: " match the pattern too.
	switch {
	case strings.Contains(s, "::"), strings.Count(s, ":") >= 5:
		return "<ip>"
	case strings.ContainsAny(s, "abcdefABCDEF") && !strings.HasSuffix(s, ":"):
		return "<ip>"
	}
	return s
}
