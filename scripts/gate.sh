#!/usr/bin/env bash
# Run the full local CI gate, one step at a time, and say which step failed.
#
# Usage:
#   scripts/gate.sh            # every step
#   scripts/gate.sh -fast      # skip the race detector and cross-compile
#
# Every step runs and is reported by name, with the tail of its output when it
# fails. Independent steps run in three lanes at once. The steps that may write
# to the tree (tidy, sitegen) run alone, because the tests read those files.
#
# golangci-lint is the released binary, fetched once into the cache: `go run`
# refuses this module's toolchain before it reads the config.

set -uo pipefail

LINT_VERSION=2.12.2
GOVULNCHECK=golang.org/x/vuln/cmd/govulncheck@v1.6.0

cd "$(dirname "$0")/.." || exit 1

fast=false
while [[ $# -gt 0 ]]; do
    case $1 in
        -fast|--fast) fast=true; shift ;;
        -h|--help)
            printf 'Usage: %s [-fast|--fast]\n' "$0"
            exit 0
            ;;
        *)
            printf 'gate.sh: unknown option: %s\n' "$1" >&2
            printf 'Usage: %s [-fast|--fast]\n' "$0" >&2
            exit 2
            ;;
    esac
done

results=$(mktemp -d) || exit 1
trap 'rm -rf "$results"' EXIT

step() {
    local name=$1
    shift
    local out start=$SECONDS
    if out=$("$@" 2>&1); then
        printf 'ok   %s (%ds)\n' "$name" $(( SECONDS - start ))
    else
        # One printf, so output from another lane cannot land inside it.
        printf '%s\n' "FAIL $name
$(printf '%s\n' "$out" | tail -20 | sed 's/^/     /')"
        : >"$results/$name"
    fi
}

gofmt_clean() {
    local unformatted
    unformatted=$(gofmt -l .)
    [[ -z $unformatted ]] || { printf '%s\n' "$unformatted"; return 1; }
}

tidy_clean() {
    go mod tidy && git diff --exit-code go.mod go.sum
}

cross_compile() {
    local native_os native_arch os arch
    native_os=$(go env GOOS) || return 1
    native_arch=$(go env GOARCH) || return 1
    for os in linux darwin; do
        for arch in amd64 arm64; do
            if [[ $os == "$native_os" && $arch == "$native_arch" ]]; then
                continue
            fi
            GOOS=$os GOARCH=$arch go build ./... || return 1
        done
    done
}

eastasian() {
    RUNEWIDTH_EASTASIAN=1 go test ./internal/ui/... ./internal/textwidth/ ./internal/clirender/ ./internal/glyph/ ./internal/model/
}

lint() {
    local goos goarch cache dir tmp archive base expected actual
    goos=$(go env GOOS) || return 1
    goarch=$(go env GOARCH) || return 1
    cache=${XDG_CACHE_HOME:-$HOME/.cache}/hostveil
    dir=$cache/golangci-lint-$LINT_VERSION-$goos-$goarch
    if [[ ! -x $dir/golangci-lint ]]; then
        mkdir -p "$cache" || return 1
        tmp=$(mktemp -d "$cache/.golangci-lint-XXXXXX") || return 1
        archive="golangci-lint-$LINT_VERSION-$goos-$goarch.tar.gz"
        base="https://github.com/golangci/golangci-lint/releases/download/v$LINT_VERSION"
        if ! curl -fsSL --proto '=https' --tlsv1.2 "$base/$archive" -o "$tmp/$archive" ||
            ! curl -fsSL --proto '=https' --tlsv1.2 "$base/golangci-lint-$LINT_VERSION-checksums.txt" -o "$tmp/checksums.txt"; then
            rm -rf "$tmp"
            return 1
        fi
        expected=$(awk -v f="$archive" 'NF == 2 && ($2 == f || $2 == "*" f) { print tolower($1) }' "$tmp/checksums.txt")
        if [[ -z $expected ]] || [[ $(printf '%s\n' "$expected" | wc -l | tr -d ' ') -ne 1 ]]; then
            printf 'golangci-lint checksum entry missing or ambiguous for %s\n' "$archive" >&2
            rm -rf "$tmp"
            return 1
        fi
        if command -v sha256sum >/dev/null 2>&1; then
            actual=$(sha256sum "$tmp/$archive" | awk '{print tolower($1)}')
        elif command -v shasum >/dev/null 2>&1; then
            actual=$(shasum -a 256 "$tmp/$archive" | awk '{print tolower($1)}')
        else
            printf 'no sha256 tool available to verify %s\n' "$archive" >&2
            rm -rf "$tmp"
            return 1
        fi
        if [[ $expected != "$actual" ]]; then
            printf 'golangci-lint checksum mismatch for %s\n' "$archive" >&2
            rm -rf "$tmp"
            return 1
        fi
        if ! tar xzf "$tmp/$archive" -C "$tmp" || [[ ! -x $tmp/golangci-lint-$LINT_VERSION-$goos-$goarch/golangci-lint ]]; then
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$dir"
        if ! mv "$tmp/golangci-lint-$LINT_VERSION-$goos-$goarch" "$dir"; then
            rm -rf "$tmp"
            return 1
        fi
        rm -rf "$tmp"
    fi
    "$dir/golangci-lint" run ./...
}

site_clean() {
    # sitegen also writes the computed counts into its source and the READMEs.
    local changes
    go run ./cmd/sitegen >/dev/null || return 1
    changes=$(git status --porcelain site/ cmd/sitegen/content/ README.md README.ko.md)
    [[ -z $changes ]] || { printf '%s\n' "$changes"; return 1; }
}

install_sum() {
    if command -v sha256sum >/dev/null 2>&1; then
        (cd scripts && sha256sum -c install.sh.sha256)
    elif command -v shasum >/dev/null 2>&1; then
        (cd scripts && shasum -a 256 -c install.sh.sha256)
    else
        printf 'no sha256 tool available\n' >&2
        return 1
    fi
}

step build go build ./...
step gofmt gofmt_clean
step tidy tidy_clean

# The lanes share the machine: half the cores go to the race tests, which take
# the longest, and a quarter to each of the others.
cores=$(getconf _NPROCESSORS_ONLN 2>/dev/null || echo 4)
export GOFLAGS="${GOFLAGS:+$GOFLAGS }-p=$(( cores > 7 ? cores / 4 : 2 ))"
{
    if $fast; then
        step test go test ./...
    else
        step race go test -race -p "$(( cores > 3 ? cores / 2 : 2 ))" ./...
    fi
} &
{
    if ! $fast; then
        step cross-compile cross_compile
    fi
    step eastasian eastasian
    step install.sh install_sum
} &
{
    step vet go vet ./...
    step lint lint
    step govulncheck go run "$GOVULNCHECK" ./...
} &
wait
step sitegen site_clean

# A distribution's Go reports a version like go1.26.5-X:nodwarf5, which
# govulncheck cannot parse, so it drops the standard library from the scan and
# still says "No vulnerabilities found".
if go version | grep -Eq 'go[0-9.]+-'; then
    printf 'note govulncheck did not scan the standard library on %s; CI does\n' "$(go version | awk '{print $3}')"
fi

failed=()
for f in "$results"/*; do
    [[ -e $f ]] && failed+=("${f##*/}")
done
if (( ${#failed[@]} > 0 )); then
    printf '\n%d step(s) failed: %s\n' "${#failed[@]}" "${failed[*]}"
    exit 1
fi
printf '\nall steps passed\n'
