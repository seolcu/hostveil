#!/usr/bin/env bash
set -euo pipefail

VERSION=""
VERSION_EXPLICIT=false
SKIP_TRIVY=false
FORCE=false
UNINSTALL=false

# The repository every release artifact is fetched from, and the one the
# build provenance attestation must name. One constant so a URL and the
# identity being verified can never drift apart.
REPO="seolcu/hostveil"

# Colors mean one thing across all of hostveil: risk and success/failure,
# never structure. This matches internal/clirender/text.go, the only other
# place in the codebase that colors raw sequential terminal output: plain
# 16-color ANSI, since a shell script can't assume
# 24-bit support, and gated the same way `colorEnabled()` gates the CLI.
if [[ -t 1 && -z "${NO_COLOR+x}" ]]; then
  BOLD=$'\033[1m'; DIM=$'\033[2m'; RESET=$'\033[0m'
  RED=$'\033[31m'; GREEN=$'\033[32m'; YELLOW=$'\033[33m'
else
  BOLD=''; DIM=''; RESET=''; RED=''; GREEN=''; YELLOW=''
fi

usage() {
  cat <<'EOF'
Usage: install.sh [options]

Options:
  --version vX.Y.Z   Install a specific Hostveil release (v prefix optional)
  --no-trivy         Skip the optional trivy (image CVE scanner) install
  --no-deps          Install Hostveil only (same as --no-trivy)
  --yes, -y          Non-interactive mode (install optional dependencies)
  --uninstall        Remove Hostveil, and say where its saved state lives
  --help, -h         Show this help

Re-running this script installs over an existing Hostveil, which is the
supported way to upgrade: the binary is replaced and your saved scans and
rollback checkpoints are left alone.
EOF
}

package_owner() {
  local path=$1
  if command -v dpkg >/dev/null 2>&1 && dpkg -S "$path" 2>/dev/null | grep -q '^hostveil:'; then
    echo "the Hostveil .deb package"
    return 0
  fi
  if command -v rpm >/dev/null 2>&1 && rpm -qf "$path" 2>/dev/null | grep -q '^hostveil-'; then
    echo "the Hostveil RPM package"
    return 0
  fi
  return 1
}

# uninstall removes what this script installed, and nothing else.
#
# It does not delete the state directory. That is where the
# rollback checkpoints live (the backups of every file Hostveil has edited
# on this host) and removing Hostveil is not a statement that the operator
# no longer wants the ability to undo what it did. So the path is printed
# with the command to remove it, and the decision stays theirs.
#
# trivy is likewise left in place: this script offers to install it, but it
# is a general-purpose scanner that may well predate Hostveil or be used by
# something else, and silently removing another tool is not ours to do.
uninstall() {
  local removed=false
  local target="${BIN_DIR}/hostveil"

  if [[ -e "$target" ]]; then
    if owner=$(package_owner "$target"); then
      echo "${RED}ERROR:${RESET} ${target} is owned by ${owner}; the install script will not bypass its package database." >&2
      echo "  Use: hostveil uninstall --yes" >&2
      return 1
    fi
    "${SUDO[@]}" rm -f "$target"
    echo "  ${GREEN}✓${RESET} removed ${target}"
    removed=true
  else
    echo "  Hostveil is not installed at ${target}"
  fi

  # The add-ons Hostveil installed; see internal/addon.
  local addons=/usr/local/libexec/hostveil
  if [[ -d "$addons" ]]; then
    "${SUDO[@]}" rm -f "$addons/hostveil-triage"
    "${SUDO[@]}" rmdir "$addons" 2>/dev/null || true
    echo "  ${GREEN}✓${RESET} removed the add-ons in ${addons}"
  fi

  local state="" state_sudo=""
  if [[ -d /var/lib/hostveil ]]; then
    state=/var/lib/hostveil
    state_sudo="${SUDO[*]:+sudo }"
  elif [[ -d "${HOME}/.local/share/hostveil" ]]; then
    state="${HOME}/.local/share/hostveil"
  fi

  if [[ -n "${state}" ]]; then
    echo ""
    echo "  Saved scans and rollback checkpoints are still in:"
    echo "    ${state}"
    echo "  Those checkpoints are the backups of every file Hostveil edited here."
    echo "  Delete them only if you no longer need to undo any of its fixes:"
    echo "    ${state_sudo}rm -rf \"${state}\""
  fi

  if command -v trivy >/dev/null 2>&1; then
    echo ""
    echo "  trivy is still installed. It is a general-purpose scanner, so this"
    echo "  script does not remove it. To remove it: ${SUDO[*]:+sudo }rm -f \"$(command -v trivy)\""
  fi

  if [[ "$removed" == true ]]; then
    echo ""
    echo "  Done."
  fi
}

while [[ $# -gt 0 ]]; do
  case "$1" in
    --version)
      if [[ $# -lt 2 ]]; then
        echo "${RED}ERROR:${RESET} --version requires a value" >&2
        usage >&2
        exit 1
      fi
      VERSION="${2#v}"
      VERSION_EXPLICIT=true
      shift 2
      ;;
    --version=*)
      VERSION="${1#--version=}"
      VERSION="${VERSION#v}"
      VERSION_EXPLICIT=true
      shift
      ;;
    --no-trivy) SKIP_TRIVY=true; shift ;;
    --no-deps) SKIP_TRIVY=true; shift ;;
    --yes|-y) FORCE=true; shift ;;
    --uninstall) UNINSTALL=true; shift ;;
    --help|-h) usage; exit 0 ;;
    *)
      echo "${RED}ERROR:${RESET} Unknown option: $1" >&2
      usage >&2
      exit 1
      ;;
  esac
done

if [[ "$VERSION_EXPLICIT" == true && -z "$VERSION" ]]; then
  echo "${RED}ERROR:${RESET} --version requires a non-empty version (e.g. v2.6.0)" >&2
  exit 1
fi
if [[ "$VERSION_EXPLICIT" == true && ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "${RED}ERROR:${RESET} --version must be a release version such as v3.21.0" >&2
  exit 1
fi

if [[ "$UNINSTALL" != true ]]; then
  echo "${BOLD}▣ Hostveil${RESET}${DIM}: guided hardening for self-hosted Linux${RESET}"
fi

# ─── OS / ARCH ────────────────────────────────────────────────────────────
OS=$(uname -s | tr '[:upper:]' '[:lower:]')
case "$OS" in
  linux)  BIN_DIR="/usr/bin" ;;
  darwin) BIN_DIR="/usr/local/bin" ;;
  *)
    echo "${RED}ERROR:${RESET} Unsupported OS: $OS" >&2
    exit 1
    ;;
esac

# ─── privilege ────────────────────────────────────────────────────────────
# Installing into /usr/bin on Linux needs root. Which is not the same as needing
# sudo, and the script used to assume it was: it called `sudo install`
# unconditionally, so on a host where you are *already* root and sudo is not
# installed it got all the way through downloading and verifying and then died
# with "sudo: command not found". That is not an exotic host: Debian's own
# default is root-only administration with no sudo, and every
# `docker run … | bash` is the same shape. On macOS, /usr/bin is protected by
# SIP, so binaries go to /usr/local/bin.
#
# An array so that the empty case expands to nothing at
# all, instead of to an empty argument that `install` would read as a filename.
SUDO=()
if [[ ${EUID} -ne 0 ]]; then
  if [[ "$OS" == "darwin" && -d "$BIN_DIR" && -w "$BIN_DIR" ]]; then
    :
  elif command -v sudo &>/dev/null; then
    SUDO=(sudo)
  else
    if [[ "$UNINSTALL" == true ]]; then
      echo "${RED}ERROR:${RESET} removing ${BIN_DIR}/hostveil needs root, and sudo is not available." >&2
    else
      echo "${RED}ERROR:${RESET} installing into ${BIN_DIR} needs root, and sudo is not available." >&2
    fi
    echo "  Re-run this as root, or install sudo first." >&2
    exit 1
  fi
fi

if [[ "$UNINSTALL" == true ]]; then
  uninstall
  exit 0
fi

ARCH=$(uname -m)
case "$ARCH" in
  x86_64|amd64) ARCH="amd64" ;;
  aarch64|arm64) ARCH="arm64" ;;
  *)
    echo "${RED}ERROR:${RESET} Unsupported architecture: $ARCH" >&2
    exit 1
    ;;
esac

WORK_DIR=$(mktemp -d)
trap 'rm -rf "$WORK_DIR"' EXIT

# ─── HELPERS ──────────────────────────────────────────────────────────────
github_latest_tag() {
  local repo=$1
  local url tag
  url=$(curl -fsSL --proto '=https' --tlsv1.2 --retry 3 -o /dev/null -w '%{url_effective}' \
    "https://github.com/${repo}/releases/latest") || return 1
  tag=${url##*/}
  tag=${tag#v}
  if [[ -z "$tag" || "$tag" == "latest" ]]; then
    return 1
  fi
  echo "$tag"
}

sha256_hash() {
  if command -v sha256sum &>/dev/null; then
    sha256sum "$1" 2>/dev/null | awk '{print tolower($1)}'
  elif command -v shasum &>/dev/null; then
    shasum -a 256 "$1" 2>/dev/null | awk '{print tolower($1)}'
  else
    echo ""
  fi
}

require_sha256() {
  local file=$1
  local actual
  actual=$(sha256_hash "$file")
  if [[ -z "$actual" ]]; then
    echo "  ${RED}ERROR:${RESET} no sha256 tool available to verify ${file##*/}" >&2
    exit 1
  fi
  echo "$actual"
}

extract_checksum() {
  local file=$1 target=$2
  local matches count hash
  matches=$(awk -v f="$target" 'NF == 2 && ($2 == f || $2 == "*" f) { print tolower($1) }' "$file")
  if [[ -z "$matches" ]]; then
    return 1
  fi
  count=$(printf '%s\n' "$matches" | wc -l | tr -d ' ')
  if [[ "$count" -ne 1 ]]; then
    return 2
  fi
  hash=$matches
  if [[ ! "$hash" =~ ^[0-9a-f]{64}$ ]]; then
    return 3
  fi
  printf '%s\n' "$hash"
}

install_packages() {
  case "$PM" in
    apt) "${SUDO[@]}" env DEBIAN_FRONTEND=noninteractive apt-get install -y "$@" ;;
    dnf) "${SUDO[@]}" dnf install -y "$@" ;;
    yum) "${SUDO[@]}" yum install -y "$@" ;;
    pacman) "${SUDO[@]}" pacman -S --noconfirm "$@" ;;
    apk) "${SUDO[@]}" apk add "$@" ;;
    zypper) "${SUDO[@]}" zypper install -y "$@" ;;
    brew)
      if [[ ${EUID} -eq 0 ]]; then
        echo "  ${DIM}•${RESET} $1: skipping brew as root"
        return 1
      fi
      brew install "$@"
      ;;
    *)
      echo "  ${DIM}•${RESET} $1: no package manager found, skipping (install manually)"
      return 1
      ;;
  esac
}

package_available() {
  local pkg=$1
  case "$PM" in
    apt) apt-cache show "$pkg" >/dev/null 2>&1 ;;
    *) return 0 ;;
  esac
}

# ─── PACKAGE MANAGER ──────────────────────────────────────────────────────
PM=""
if command -v apt &>/dev/null; then PM="apt"
elif command -v dnf &>/dev/null; then PM="dnf"
elif command -v yum &>/dev/null; then PM="yum"
elif command -v pacman &>/dev/null; then PM="pacman"
elif command -v apk &>/dev/null; then PM="apk"
elif command -v zypper &>/dev/null; then PM="zypper"
elif command -v brew &>/dev/null; then PM="brew"
fi

# ─── OPTIONAL DEPENDENCY: TRIVY ───────────────────────────────────────────
# Trivy enables image CVE scanning. Hostveil works fully without it, so it
# is entirely optional and can be added later.
DEP_TRIVY=true
if [[ "$SKIP_TRIVY" != true ]] && ! $FORCE && [[ -t 0 ]] && ! command -v trivy &>/dev/null; then
  printf "  Install Trivy for optional image CVE scanning? [Y/n] "
  IFS= read -r answer
  case "$answer" in
    n|N|no|NO) DEP_TRIVY=false ;;
  esac
fi

# ─── INSTALL DEPENDENCIES ─────────────────────────────────────────────────
install_tool() {
  local name=$1 && shift
  if command -v "$name" &>/dev/null; then
    echo "  ${DIM}•${RESET} $name: already installed"
    return 0
  fi
  if [[ -n "$PM" ]]; then
    if package_available "$name"; then
      echo "  ${DIM}•${RESET} $name: installing via $PM..."
      if install_packages "$@"; then
        return 0
      fi
      echo "  ${DIM}•${RESET} $name: package install failed, trying binary download..."
    else
      echo "  ${DIM}•${RESET} $name: not in $PM repos, downloading binary..."
    fi
  else
    echo "  ${DIM}•${RESET} $name: no package manager found, downloading binary..."
  fi

  case "$name" in
    trivy)
      TRIVY_VER=$(github_latest_tag aquasecurity/trivy) || {
        echo "  ${RED}ERROR:${RESET} failed to determine latest trivy version" >&2
        return 1
      }
      if [[ ! "$TRIVY_VER" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
        echo "  ${RED}ERROR:${RESET} GitHub returned an invalid trivy version: ${TRIVY_VER}" >&2
        return 1
      fi
      case "$OS" in linux) TRIVY_OS="Linux" ;; darwin) TRIVY_OS="Darwin" ;; esac
      case "$ARCH" in amd64) TRIVY_ARCH="64bit" ;; arm64) TRIVY_ARCH="ARM64" ;; esac
      TRIVY_TAR="trivy_${TRIVY_VER}_${TRIVY_OS}-${TRIVY_ARCH}.tar.gz"
      TRIVY_BASE="https://github.com/aquasecurity/trivy/releases/download/v${TRIVY_VER}"
      # Extract into its own directory. A bare `find` over $WORK_DIR would also
      # match anything named trivy that another step left there.
      TRIVY_DIR="${WORK_DIR}/trivy-unpack"
      mkdir -p "$TRIVY_DIR"

      curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "${TRIVY_BASE}/${TRIVY_TAR}" -o "${TRIVY_DIR}/${TRIVY_TAR}" || {
        echo "  ${RED}ERROR:${RESET} trivy download failed" >&2
        return 1
      }

      # Verified for the same reason Hostveil's own archive is: this is
      # installed to $BIN_DIR and Hostveil then executes it. Trivy publishes
      # checksums with every release, and skipping them here while insisting
      # on them for Hostveil would secure the front door and leave the side
      # one open.
      curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "${TRIVY_BASE}/trivy_${TRIVY_VER}_checksums.txt" \
        -o "${TRIVY_DIR}/checksums.txt" || {
        echo "  ${RED}ERROR:${RESET} could not download trivy's checksums; refusing to install it unverified" >&2
        return 1
      }
      if ! TRIVY_EXPECTED=$(extract_checksum "${TRIVY_DIR}/checksums.txt" "$TRIVY_TAR"); then
        echo "  ${RED}ERROR:${RESET} ${TRIVY_TAR} has no valid unique entry in trivy's checksums file" >&2
        return 1
      fi
      TRIVY_ACTUAL=$(require_sha256 "${TRIVY_DIR}/${TRIVY_TAR}")
      if [[ "$TRIVY_EXPECTED" != "$TRIVY_ACTUAL" ]]; then
        echo "  ${RED}ERROR:${RESET} checksum mismatch for ${TRIVY_TAR}" >&2
        echo "    expected: $TRIVY_EXPECTED" >&2
        echo "    actual:   $TRIVY_ACTUAL" >&2
        return 1
      fi

      tar xzf "${TRIVY_DIR}/${TRIVY_TAR}" -C "$TRIVY_DIR" -- trivy || {
        echo "  ${RED}ERROR:${RESET} trivy extraction failed" >&2
        return 1
      }
      TRIVY_BIN="${TRIVY_DIR}/trivy"
      if [[ -f "$TRIVY_BIN" && ! -L "$TRIVY_BIN" ]]; then
        [[ -d "$BIN_DIR" ]] || "${SUDO[@]}" mkdir -p "$BIN_DIR"
        TRIVY_TMP="${BIN_DIR}/.trivy-install-${RANDOM}-$$"
        if ! "${SUDO[@]}" install -m 755 "$TRIVY_BIN" "$TRIVY_TMP"; then
          "${SUDO[@]}" rm -f "$TRIVY_TMP" || true
          echo "  ${RED}ERROR:${RESET} trivy install failed" >&2
          return 1
        fi
        if ! "${SUDO[@]}" mv -f "$TRIVY_TMP" "${BIN_DIR}/trivy"; then
          "${SUDO[@]}" rm -f "$TRIVY_TMP" || true
          echo "  ${RED}ERROR:${RESET} trivy atomic install failed" >&2
          return 1
        fi
      else
        echo "  ${RED}ERROR:${RESET} trivy binary not found after extraction" >&2
        return 1
      fi
      ;;
    *)
      return 1
      ;;
  esac
}

if [[ "$SKIP_TRIVY" != true && "$DEP_TRIVY" == true ]]; then
  # Trivy is optional: a failed install must not abort Hostveil's install.
  install_tool trivy trivy || echo "  ${YELLOW}⚠${RESET} trivy not installed; CVE scanning will be skipped"
fi

# ─── INSTALL HOSTVEIL ────────────────────────────────────────────────────
if [[ -z "$VERSION" ]]; then
  VERSION=$(github_latest_tag "$REPO") || true
  if [[ -z "$VERSION" ]]; then
    echo "  ${RED}ERROR:${RESET} failed to determine latest Hostveil version" >&2
    echo "  Try again later or specify a version with --version vX.Y.Z" >&2
    exit 1
  fi
fi
if [[ ! "$VERSION" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
  echo "  ${RED}ERROR:${RESET} GitHub returned an invalid release version: ${VERSION}" >&2
  exit 1
fi

TARGET_BIN="${BIN_DIR}/hostveil"
if [[ -e "$TARGET_BIN" ]] && owner=$(package_owner "$TARGET_BIN"); then
  echo "  ${RED}ERROR:${RESET} ${TARGET_BIN} is owned by ${owner}." >&2
  echo "  Run 'hostveil update' so the package manager remains authoritative." >&2
  exit 1
fi

echo "  ${DIM}•${RESET} hostveil: downloading v${VERSION}..."
TAR="hostveil-${OS}-${ARCH}.tar.gz"
URL="https://github.com/${REPO}/releases/download/v${VERSION}/${TAR}"
curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "$URL" -o "${WORK_DIR}/${TAR}" || {
  echo "  ${RED}ERROR:${RESET} download failed for ${URL}" >&2
  exit 1
}

# Verification is mandatory, and every way it can fail is fatal.
#
# This used to warn and install anyway when the checksums file could not be
# fetched or did not list the archive. That turns a network-level attacker
# who can serve one file and block another into an attacker who can hand you
# any binary they like, and this binary is about to be installed to
# $BIN_DIR and run as root. There is no partial credit here: either the
# artifact matches what the release published, or it does not get installed.
echo "  ${DIM}•${RESET} hostveil: verifying checksum..."
CHECKSUM_URL="https://github.com/${REPO}/releases/download/v${VERSION}/hostveil-checksums.txt"
if ! curl -fsSL --proto '=https' --tlsv1.2 --retry 3 "$CHECKSUM_URL" -o "${WORK_DIR}/hostveil-checksums.txt"; then
  echo "  ${RED}ERROR:${RESET} could not download the checksums file for v${VERSION}" >&2
  echo "    ${CHECKSUM_URL}" >&2
  echo "    Refusing to install an unverified binary." >&2
  exit 1
fi
if ! EXPECTED=$(extract_checksum "${WORK_DIR}/hostveil-checksums.txt" "$TAR"); then
  echo "  ${RED}ERROR:${RESET} ${TAR} has no valid unique entry in the release's checksums file" >&2
  echo "    Refusing to install an unverified binary." >&2
  exit 1
fi
ACTUAL=$(require_sha256 "${WORK_DIR}/${TAR}")
if [[ "$EXPECTED" != "$ACTUAL" ]]; then
  echo "  ${RED}ERROR:${RESET} checksum mismatch for ${TAR}" >&2
  echo "    expected: $EXPECTED" >&2
  echo "    actual:   $ACTUAL" >&2
  exit 1
fi
echo "  ${GREEN}✓${RESET} checksum verified"

# The checksums file comes from the same GitHub release as the tarball, so
# matching it proves the download was not corrupted or partially swapped in
# transit. It does not prove the release itself is genuine. The release workflow
# mints a signed build provenance attestation tying the archive to the
# workflow run and commit that produced it, and that is the claim worth
# checking. Verified when gh is installed, recent enough, and authenticated;
# skipped with a warning when gh lacks the subcommand or credentials.
if command -v gh >/dev/null 2>&1; then
  if ! gh attestation verify --help >/dev/null 2>&1; then
    echo "  ${YELLOW}⚠${RESET} skipping build provenance check: installed gh does not support 'gh attestation verify'"
  elif ! gh auth status >/dev/null 2>&1 && [[ -z "${GH_TOKEN:-}${GITHUB_TOKEN:-}" ]]; then
    echo "  ${YELLOW}⚠${RESET} skipping build provenance check: gh is not authenticated (set GH_TOKEN or run 'gh auth login')"
  else
    ATTEST_ERR=""
    if ATTEST_ERR=$(gh attestation verify "${WORK_DIR}/${TAR}" --repo "$REPO" --signer-workflow "${REPO}/.github/workflows/release.yml" 2>&1 >/dev/null); then
      echo "  ${GREEN}✓${RESET} build provenance verified (built by ${REPO}'s release workflow)"
    else
      echo "  ${RED}ERROR:${RESET} build provenance could not be verified for ${TAR}." >&2
      if [[ -n "$ATTEST_ERR" ]]; then
        printf '  %s\n' "$ATTEST_ERR" >&2
      fi
      echo "  The checksum matched, but nothing proves this archive came from" >&2
      echo "  ${REPO}'s release workflow. Refusing to install." >&2
      exit 1
    fi
  fi
fi

tar xzf "${WORK_DIR}/${TAR}" -C "$WORK_DIR" -- hostveil || {
  echo "  ${RED}ERROR:${RESET} extraction failed" >&2
  exit 1
}
if [[ ! -f "${WORK_DIR}/hostveil" || -L "${WORK_DIR}/hostveil" ]]; then
  echo "  ${RED}ERROR:${RESET} archive entry 'hostveil' is not a regular file" >&2
  exit 1
fi
[[ -d "$BIN_DIR" ]] || "${SUDO[@]}" mkdir -p "$BIN_DIR"
INSTALL_TMP="${BIN_DIR}/.hostveil-install-${RANDOM}-$$"
if ! "${SUDO[@]}" install -m 755 "${WORK_DIR}/hostveil" "$INSTALL_TMP"; then
  "${SUDO[@]}" rm -f "$INSTALL_TMP" || true
  echo "  ${RED}ERROR:${RESET} install failed" >&2
  exit 1
fi
if ! "${SUDO[@]}" mv -f "$INSTALL_TMP" "$TARGET_BIN"; then
  "${SUDO[@]}" rm -f "$INSTALL_TMP" || true
  echo "  ${RED}ERROR:${RESET} atomic install failed" >&2
  exit 1
fi

if ! INSTALLED=$("$TARGET_BIN" --version 2>/dev/null); then
  echo "  ${RED}ERROR:${RESET} Hostveil installed but --version check failed" >&2
  exit 1
fi
if [[ "${INSTALLED##* }" != "v${VERSION}" ]]; then
  echo "  ${RED}ERROR:${RESET} ${TARGET_BIN} reports '${INSTALLED}', expected v${VERSION}" >&2
  exit 1
fi

RESOLVED_BIN=$(command -v hostveil 2>/dev/null || true)
if [[ -z "$RESOLVED_BIN" ]]; then
  echo "  ${YELLOW}⚠${RESET} ${BIN_DIR} is not on PATH; add ${BIN_DIR} to PATH or invoke ${TARGET_BIN}"
elif [[ "$RESOLVED_BIN" != "$TARGET_BIN" ]]; then
  echo "  ${YELLOW}⚠${RESET} 'hostveil' on PATH resolves to ${RESOLVED_BIN} while the installer wrote ${TARGET_BIN}"
fi

echo ""
echo "  ${GREEN}✓${RESET} Hostveil v${VERSION} installed (${INSTALLED})."
echo "  Run: hostveil"
echo "  Upgrade later by re-running this script; uninstall with: install.sh --uninstall"
