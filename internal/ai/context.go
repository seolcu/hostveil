package ai

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/seolcu/hostveil/internal/platform"
)

// contextFile holds the operator's own description of this host, such as "a
// personal media server, want fast security patches more than stability".
const contextFile = "ai-context.txt"

// maxContextBytes bounds the file, because its text goes into every prompt.
const maxContextBytes = 2000

// LoadContext reads the saved host description, or "" if none has been set.
func LoadContext(dir string) string {
	if dir == "" {
		return ""
	}
	b, err := platform.ReadFileBounded(filepath.Join(dir, contextFile), maxContextBytes+64)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

// SaveContext records the host description, or clears it when text is empty.
func SaveContext(dir, text string) error {
	text = strings.TrimSpace(text)
	if len(text) > maxContextBytes {
		return fmt.Errorf("context is %d bytes, over the %d-byte limit", len(text), maxContextBytes)
	}
	path := filepath.Join(dir, contextFile)
	if text == "" {
		if err := os.Remove(path); err != nil && !os.IsNotExist(err) {
			return err
		}
		return nil
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	return platform.WriteFileAtomic(path, []byte(text+"\n"), 0o600)
}
