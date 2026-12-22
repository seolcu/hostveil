package main

import (
	"os"
	"strings"

	"github.com/seolcu/hostveil/internal/history"
	"github.com/seolcu/hostveil/internal/ui/theme"
)

// themeEnv names the theme when no --theme flag is given.
const themeEnv = "HOSTVEIL_THEME"

// stateDir is where checkpoints, caches and the remembered theme live. The UIs
// receive it from here because they may not import internal/history.
func stateDir() string { return history.DefaultDir() }

// resolveTheme applies the precedence --theme > HOSTVEIL_THEME > the remembered
// choice > the default. Only a bad flag value is an error; a stale variable or
// preference file falls back.
func resolveTheme(flagValue string) (theme.Theme, error) {
	return theme.Resolve(flagValue, os.Getenv(themeEnv), stateDir())
}

// themeList renders the available theme IDs for flag help and usage text.
func themeList() string { return strings.Join(theme.IDs(), ", ") }
