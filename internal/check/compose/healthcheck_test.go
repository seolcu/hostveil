package compose

import (
	"context"
	"errors"
	"testing"

	"github.com/seolcu/hostveil/internal/check/checktest"
)

func TestAnImagesOwnHealthcheckCountsAsOne(t *testing.T) {
	argv := func(img string) []string {
		return []string{"docker", "image", "inspect", "--format", healthcheckInspectFormat, img}
	}
	ctx := context.Background()

	t.Run("the image declares one", func(t *testing.T) {
		r := checktest.New().Script("CMD-SHELL\n", argv("itzg/minecraft-server:java25")...)
		if !imageDeclaresHealthcheck(ctx, r, "itzg/minecraft-server:java25") {
			t.Error("an image with a HEALTHCHECK was read as having none")
		}
	})

	t.Run("the image disables healthcheck with NONE", func(t *testing.T) {
		r := checktest.New().Script("NONE\n", argv("custom/disabled:1")...)
		if imageDeclaresHealthcheck(ctx, r, "custom/disabled:1") {
			t.Error("an image with HEALTHCHECK NONE was read as having one")
		}
	})

	t.Run("the image declares none", func(t *testing.T) {
		r := checktest.New().Script("\n", argv("lscr.io/linuxserver/jellyfin:latest")...)
		if imageDeclaresHealthcheck(ctx, r, "lscr.io/linuxserver/jellyfin:latest") {
			t.Error("an image with no HEALTHCHECK was read as having one")
		}
	})

	// Keeping the finding is the error that does not hide a missing
	// healthcheck.
	t.Run("the image cannot be inspected", func(t *testing.T) {
		r := checktest.New().Fail(errors.New("no such image"), argv("ghcr.io/absent:1")...)
		if imageDeclaresHealthcheck(ctx, r, "ghcr.io/absent:1") {
			t.Error("an image that could not be inspected was read as declaring a healthcheck")
		}
	})

	t.Run("no image named", func(t *testing.T) {
		if imageDeclaresHealthcheck(ctx, checktest.New(), "  ") {
			t.Error("an empty image name produced an answer")
		}
	})

	// Searching the output for the word would match any image that mentions it.
	t.Run("an unexpected answer is a miss", func(t *testing.T) {
		r := checktest.New().Script("{\"Config\":{\"Healthcheck\":null}}\n", argv("weird:1")...)
		if imageDeclaresHealthcheck(ctx, r, "weird:1") {
			t.Error("an unparsed answer was read as a healthcheck")
		}
	})
}
