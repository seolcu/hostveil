package glyph

// Resolve picks the set to draw with: an explicit flag wins, then the
// environment, then Plain. Only a bad flag is an error, because a stale
// environment variable is not a reason to refuse to start.
func Resolve(flag, env string) (Set, error) {
	if flag != "" {
		s, ok := Lookup(flag)
		if !ok {
			return Plain, &unknownSetError{name: flag}
		}
		return s, nil
	}
	if s, ok := Lookup(env); ok {
		return s, nil
	}
	return Plain, nil
}
