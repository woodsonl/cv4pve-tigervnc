#!/bin/bash

# Exit immediately if any command fails.
set -euo pipefail

# Every path below is relative to the project, so run from the project root
# regardless of the caller's working directory.
cd "$(dirname "${BASH_SOURCE[0]}")"

SOURCE_DIR="$(pwd -P)"

# This script compiles and packages only. It never touches /Applications or a
# running copy: install.sh owns replacement, and release.sh publishes the
# packaged artifact to GitHub. The bundle is macOS-only, like the tools it
# calls (ditto, codesign), so fail closed on any other platform instead of
# letting a later step fail with a misleading message.
if [ "$(uname -s)" != "Darwin" ]; then
    echo "Error: build.sh is macOS-only (uname reports $(uname -s))." >&2
    exit 1
fi
for tool in ditto codesign; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: required tool not found on PATH: $tool" >&2
        exit 1
    fi
done

APP_NAME="cv4pve-vdi"

# VERSION mirrors the wrapped upstream release (sync_upstream.py maintains it).
# make_vdi_app.py accepts one to three numeric components, so match that here
# instead of inventing a second version grammar.
APP_VERSION="$(< VERSION)"
if [[ ! "$APP_VERSION" =~ ^[0-9]+(\.[0-9]+){0,2}$ ]]; then
    echo "Error: VERSION must hold one to three dot-separated integers: $APP_VERSION" >&2
    exit 1
fi

BUILD_DIR="${BUILD_DIR:-.build}"
if [ -L "$BUILD_DIR" ]; then
    echo "Error: BUILD_DIR must not be a symbolic link: $BUILD_DIR" >&2
    exit 1
fi
mkdir -p "$BUILD_DIR"
BUILD_DIR="$(cd "$BUILD_DIR" && pwd -P)"
case "$BUILD_DIR" in
    "$SOURCE_DIR"|"$SOURCE_DIR"/*)
        if ! git -C "$SOURCE_DIR" check-ignore -q -- "$BUILD_DIR"; then
            echo "Error: BUILD_DIR inside the checkout is not ignored by Git: $BUILD_DIR" >&2
            echo "Add it to .gitignore or pick a BUILD_DIR outside the checkout." >&2
            exit 1
        fi
        ;;
esac

# Every build replaces the same bundle and artifact paths. Hold one lock for
# this build directory so concurrent invocations cannot mix their outputs.
exec 9>>"$BUILD_DIR/.build.lock"
if ! lockf -s -t 0 9; then
    echo "Error: another build is already running for $BUILD_DIR." >&2
    exit 1
fi

# Sweep scratch left by a build that died before its EXIT trap could run
# (SIGKILL, power loss). Safe only under the lock just taken: no live build
# owns these names in this BUILD_DIR right now.
rm -f "$BUILD_DIR"/release-manifest.?????? "$BUILD_DIR"/override-binary.?????? 2>/dev/null || true

override_snapshot=""
cleanup_build() {
    if [ -n "$override_snapshot" ]; then
        rm -f "$override_snapshot"
    fi
    if [ -n "${BUILD_INPUT_DIR:-}" ]; then
        rm -rf "$BUILD_INPUT_DIR"
    fi
    exec 9>&-
}
trap cleanup_build EXIT

# Provenance is only trustworthy when git can answer. Fail the build instead
# of recording a falsely clean manifest for a tree nobody checked.
if ! SOURCE_COMMIT="$(git rev-parse HEAD 2>/dev/null)"; then
    echo "Error: cannot identify the source commit (git rev-parse HEAD failed)." >&2
    echo "Build from a git checkout." >&2
    exit 1
fi
if ! SOURCE_STATUS_TEXT="$(git status --porcelain 2>/dev/null)"; then
    echo "Error: cannot determine the source checkout state (git status failed)." >&2
    exit 1
fi
SOURCE_DIRTY=0
if [ -n "$SOURCE_STATUS_TEXT" ]; then
    SOURCE_DIRTY=1
fi
# Assume-unchanged and skip-worktree entries are invisible to git status, so
# a dirty boolean alone cannot prove the tree that was read. Refuse to stamp
# provenance for a checkout carrying either flag (lowercase ls-files -v tags
# are assume-unchanged; uppercase S is skip-worktree). The listing is captured
# with its exit status first: a pipeline into grep -q would read a git
# failure (or SIGPIPE after an early match) as "no hidden entries".
check_hidden_entries() {
    # Reads the raw index flags from git ls-files --debug instead of the -v
    # tag letters: some git versions tag fsmonitor-clean files lowercase in
    # -v output, which would read as assume-unchanged, while the flag bits
    # (0x8000 assume-unchanged, 0x40000000 skip-worktree) mean the same on
    # every version. A git failure is fatal here, never a pass.
    hidden_status=0
    python3 -c '
import re
import subprocess
import sys

result = subprocess.run(
    ["git", "ls-files", "--debug"], capture_output=True, text=True)
if result.returncode != 0:
    sys.exit(2)
for line in result.stdout.splitlines():
    match = re.search(r"flags: ([0-9a-fA-F]+)", line)
    if match and int(match.group(1), 16) & 0x40008000:
        sys.exit(1)
' || hidden_status=$?
    if [ "$hidden_status" -eq 2 ]; then
        echo "Error: cannot list tracked files (git ls-files failed)." >&2
        exit 1
    fi
    if [ "$hidden_status" -ne 0 ]; then
        echo "Error: checkout has assume-unchanged or skip-worktree entries." >&2
        echo "Clear them (git update-index --no-assume-unchanged / --no-skip-worktree)" >&2
        echo "so provenance reflects the real tree, then rebuild." >&2
        exit 1
    fi
}
check_hidden_entries

# Digest of every input the packaging step executes or reads, over file
# contents only (paths excluded, so a snapshot directory digests the same).
# Captured here and rechecked before the manifest is written.
input_digest() {
    for input_file in make_vdi_app.py sync_upstream.py icon.svg VERSION \
        upstream.lock.json; do
        if [ -f "$1/$input_file" ]; then
            shasum -a 256 "$1/$input_file" | awk '{print $1}'
        fi
    done | shasum -a 256 | awk '{print $1}'
}

# A clean build executes and reads a snapshot of the captured commit, never
# the live worktree, so an edit landing or reverting during the download or
# packaging cannot change what was built while the manifest still names the
# clean commit. Dirty builds keep using the worktree and stay stamped dirty,
# which install.sh and release.sh refuse downstream.
BUILD_INPUT_DIR=""
INPUT_BASE="$SOURCE_DIR"
if [ "$SOURCE_DIRTY" = "0" ]; then
    BUILD_INPUT_DIR="$(mktemp -d "$BUILD_DIR/source.XXXXXX")"
    git archive --format=tar "$SOURCE_COMMIT" | tar -x -C "$BUILD_INPUT_DIR"
    INPUT_BASE="$BUILD_INPUT_DIR"
fi
SOURCE_INPUT_DIGEST="$(input_digest "$INPUT_BASE")"

# A failed rebuild must not leave the previous generation's manifest and zip
# pair looking current. Remove them (and zips of other versions) up front,
# under the build lock.
rm -f "$BUILD_DIR/release-manifest" "$BUILD_DIR/$APP_NAME-$APP_VERSION.zip"
for old_zip in "$BUILD_DIR"/cv4pve-vdi-*.zip; do
    [ -f "$old_zip" ] || continue
    case "$(basename "$old_zip")" in
        "$APP_NAME-$APP_VERSION.zip") ;;
        *) rm -f "$old_zip" ;;
    esac
done

# The binary wrapped into the bundle. By default it is the pinned upstream
# release from upstream.lock.json, downloaded and hash-checked through
# sync_upstream.fetch_locked_binary. CV4PVE_VDI_BINARY overrides it with a
# local build, for example a dotnet publish of a cv4pve-vdi source checkout.
# The override is snapshotted first, so the bytes hashed for the manifest are
# the bytes wrapped, even if the source path changes under a running publish.
if [ -n "${CV4PVE_VDI_BINARY:-}" ]; then
    override_path="$CV4PVE_VDI_BINARY"
    case "$override_path" in
        /*) ;;
        *) override_path="$SOURCE_DIR/$override_path" ;;
    esac
    if [ ! -f "$override_path" ] || [ ! -x "$override_path" ]; then
        echo "Error: CV4PVE_VDI_BINARY is not an executable file: $CV4PVE_VDI_BINARY" >&2
        exit 1
    fi
    override_snapshot="$(mktemp "$BUILD_DIR/override-binary.XXXXXX")"
    cp "$override_path" "$override_snapshot"
    chmod +x "$override_snapshot"
    # The pinned path proves Mach-O shape and host architecture during
    # extraction. Hold an override to the same bar before it can be wrapped:
    # a wrong-architecture binary would build and sign, then never launch.
    if ! python3 -c 'import struct, sys; sys.path.insert(0, "."); import sync_upstream as s; data = open(sys.argv[1], "rb").read(16); _n, cpu = s._ARCH.get(s._machine(), ("", None)); ok = len(data) == 16 and data[:4] == s._MACHO_64_LE and cpu is not None and struct.unpack("<I", data[4:8])[0] == cpu and struct.unpack("<I", data[12:16])[0] == s._MH_EXECUTE; sys.exit(0 if ok else 1)' "$override_snapshot"; then
        echo "Error: CV4PVE_VDI_BINARY is not a host-architecture Mach-O executable: $CV4PVE_VDI_BINARY" >&2
        exit 1
    fi
    BINARY="$override_snapshot"
    SOURCE="override:$(shasum -a 256 "$BINARY" | awk '{print $1}')"
else
    echo "Downloading pinned upstream cv4pve-vdi $APP_VERSION (see upstream.lock.json)..."
    if ! BINARY="$(python3 -c 'import sys; sys.path.insert(0, "."); import sync_upstream; print(sync_upstream.fetch_locked_binary(sys.argv[1], sys.argv[2]))' "$BUILD_DIR" "$APP_VERSION")"; then
        echo "Error: could not obtain the pinned upstream binary." >&2
        exit 1
    fi
    SOURCE="upstream:$APP_VERSION"
fi

echo "=== Building $APP_NAME $APP_VERSION bundle ==="
echo "Source: $SOURCE"
echo "Source commit: $SOURCE_COMMIT (dirty: $SOURCE_DIRTY)"

python3 "$INPUT_BASE/make_vdi_app.py" --binary "$BINARY" \
    --icon "$INPUT_BASE/icon.svg" --out "$BUILD_DIR" --version "$APP_VERSION"

BUNDLE_PATH="$BUILD_DIR/cv4pve-vdi.app"
codesign --verify --deep --strict "$BUNDLE_PATH"

ARTIFACT="$APP_NAME-$APP_VERSION.zip"
rm -f "$BUILD_DIR/$ARTIFACT"
(cd "$BUILD_DIR" && ditto -c -k --sequesterRsrc --keepParent "cv4pve-vdi.app" "$ARTIFACT")

# Bind the packaged artifact to the exact source that produced it.
# install.sh and release.sh verify this manifest before they touch anything.
# The download and packaging above can take a while. If the tree moved under
# the build, the captured provenance no longer describes the inputs that were
# actually consumed, so refuse instead of writing a manifest that lies.
if ! final_commit="$(git rev-parse HEAD 2>/dev/null)" \
    || [ "$final_commit" != "$SOURCE_COMMIT" ]; then
    echo "Error: source commit changed during the build; no manifest was written." >&2
    echo "Re-run ./build.sh from a stable checkout." >&2
    exit 1
fi
if ! final_status="$(git status --porcelain 2>/dev/null)"; then
    echo "Error: cannot re-check the source checkout state; no manifest was written." >&2
    exit 1
fi
check_hidden_entries
if [ "$final_status" != "$SOURCE_STATUS_TEXT" ] \
    || [ "$(input_digest "$INPUT_BASE")" != "$SOURCE_INPUT_DIGEST" ]; then
    echo "Error: source tree changed during the build; no manifest was written." >&2
    echo "Re-run ./build.sh from a stable checkout." >&2
    exit 1
fi

package_sha256="$(shasum -a 256 "$BUILD_DIR/$ARTIFACT" | awk '{print $1}')"
manifest_tmp="$(mktemp "$BUILD_DIR/release-manifest.XXXXXX")"
{
    printf 'artifact=%s\n' "$ARTIFACT"
    printf 'version=%s\n' "$APP_VERSION"
    printf 'sha256=%s\n' "$package_sha256"
    printf 'source_commit=%s\n' "$SOURCE_COMMIT"
    printf 'source_dirty=%s\n' "$SOURCE_DIRTY"
    printf 'source=%s\n' "$SOURCE"
} > "$manifest_tmp"
mv "$manifest_tmp" "$BUILD_DIR/release-manifest"

echo "=== Build complete: $BUILD_DIR/$ARTIFACT ==="
echo "Note: make_vdi_app.py signs the bundle ad hoc. Downloaded copies may" >&2
echo "need the one-time Gatekeeper override described in release.sh notes." >&2
