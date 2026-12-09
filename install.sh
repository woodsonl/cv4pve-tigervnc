#!/bin/bash

# Exit immediately if any command fails.
set -euo pipefail

# Every path below is relative to the project, so run from the project root
# regardless of the caller's working directory.
cd "$(dirname "${BASH_SOURCE[0]}")"

SOURCE_DIR="$(pwd -P)"

# Supervised replacement of the installed bundle with the one build.sh
# packaged. The bundle swap itself is make_vdi_app.install(), the tested
# helper sync_upstream.py also uses, with its staging, backup, and rollback
# behavior. This script owns the manifest checks, the graceful quit of a
# running copy, and the relaunch check around it. macOS only, like the tools
# it calls (ditto, codesign, PlistBuddy, open).
if [ "$(uname -s)" != "Darwin" ]; then
    echo "Error: install.sh is macOS-only (uname reports $(uname -s))." >&2
    exit 1
fi
for tool in ditto codesign pgrep osascript open; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: required tool not found on PATH: $tool" >&2
        exit 1
    fi
done
if [ ! -x /usr/libexec/PlistBuddy ]; then
    echo "Error: required tool not found: /usr/libexec/PlistBuddy" >&2
    exit 1
fi

APP_NAME="cv4pve-vdi"
BUNDLE_ID="se.corsinvest.cv4pve-vdi"
APP_VERSION="$(< VERSION)"
if [[ ! "$APP_VERSION" =~ ^[0-9]+(\.[0-9]+){0,2}$ ]]; then
    echo "Error: VERSION must hold one to three dot-separated integers: $APP_VERSION" >&2
    exit 1
fi

INSTALL_DIR="${INSTALL_DIR:-/Applications}"
if [ ! -d "$INSTALL_DIR" ]; then
    echo "Error: INSTALL_DIR does not exist: $INSTALL_DIR" >&2
    exit 1
fi
INSTALL_DIR="$(cd "$INSTALL_DIR" && pwd -P)"
if [ "$INSTALL_DIR" = "$SOURCE_DIR" ]; then
    echo "Error: refusing to install over the source checkout." >&2
    exit 1
fi

# A clean checkout ties the installed bundle to a commit anyone can fetch.
# ALLOW_DIRTY_INSTALL=1 installs the current tree as a local snapshot
# instead. It waives the clean and commit checks, not the manifest
# verification below. A git failure is not a clean tree: refuse unless the
# snapshot path was chosen explicitly.
ALLOW_DIRTY_INSTALL="${ALLOW_DIRTY_INSTALL:-0}"
case "$ALLOW_DIRTY_INSTALL" in
    0|1) ;;
    *)
        echo "Error: ALLOW_DIRTY_INSTALL must be 0 or 1." >&2
        exit 1
        ;;
esac
if ! worktree_status="$(git status --porcelain 2>/dev/null)"; then
    if [ "$ALLOW_DIRTY_INSTALL" != "1" ]; then
        echo "Error: cannot determine the source checkout state (git status failed)." >&2
        echo "Refusing to treat an unchecked tree as clean." >&2
        exit 1
    fi
    worktree_status="unknown (git status failed; snapshot install requested)"
fi
if [ -n "$worktree_status" ] && [ "$ALLOW_DIRTY_INSTALL" != "1" ]; then
    echo "Error: refusing to install from a dirty source checkout." >&2
    echo "Commit or restore the checkout and rebuild, or set ALLOW_DIRTY_INSTALL=1" >&2
    echo "to install this tree as a local snapshot." >&2
    exit 1
fi

BUILD_DIR="${BUILD_DIR:-.build}"
if [ -L "$BUILD_DIR" ]; then
    echo "Error: BUILD_DIR must not be a symbolic link: $BUILD_DIR" >&2
    exit 1
fi
manifest="$BUILD_DIR/release-manifest"
if [ ! -f "$manifest" ] || [ -L "$manifest" ]; then
    echo "Error: $manifest is missing or is not a regular file." >&2
    echo "Run ./build.sh first." >&2
    exit 1
fi

# Snapshot the manifest once and read every field from the snapshot. The
# build replaces the manifest atomically, but field-by-field reads of the
# live file could mix fields across two build generations.
workdir="$(mktemp -d "$INSTALL_DIR/.cv4pve-vdi-install.XXXXXX")"
quit_app=0
swap_committed=0
cleanup_install() {
    # If this script quit a running app and the swap never committed, put an
    # app back before cleaning up. The guarded paths below (rechecks, backup
    # failure) exit through this same trap.
    if [ "$quit_app" = "1" ] && [ "$swap_committed" != "1" ] \
        && [ -d "$installed_app" ]; then
        open "$installed_app" >/dev/null 2>&1 || true
    fi
    rm -rf "$workdir"
}
trap cleanup_install EXIT

# No shell-side lock: make_vdi_app.install takes its per-destination lock
# for the staging copy and swap, and a second lock file here could never
# exclude the sync_upstream.py install path anyway. The provenance recheck
# immediately before the helper call below narrows the remaining window.

# Sweep staging and kept-backup directories a killed install left in
# INSTALL_DIR. Only entries older than a day are touched, so a concurrent
# live install's fresh directories are never collected here.
find "$INSTALL_DIR" -maxdepth 1 -name '.cv4pve-vdi-install.*' -type d \
    -mtime +0 -exec rm -rf {} + 2>/dev/null || true
find "$INSTALL_DIR" -maxdepth 1 -name '.cv4pve-vdi-previous.*' -type d \
    -mtime +0 -exec rm -rf {} + 2>/dev/null || true
manifest_snapshot="$workdir/release-manifest"
cp "$manifest" "$manifest_snapshot"
manifest="$manifest_snapshot"

# The manifest must carry each field exactly once. A duplicated or missing
# field makes the record ambiguous, so refuse instead of guessing.
manifest_field() {
    local key="$1"
    local count value
    count="$(awk -F= -v k="$key" '$1 == k { n++ } END { print n + 0 }' "$manifest")"
    if [ "$count" != "1" ]; then
        echo "Error: $manifest must contain exactly one '$key' field." >&2
        exit 1
    fi
    value="$(awk -F= -v k="$key" '$1 == k { sub(/^[^=]*=/, ""); print; exit }' "$manifest")"
    printf '%s' "$value"
}

ARTIFACT="$(manifest_field artifact)"
RECORDED_VERSION="$(manifest_field version)"
RECORDED_SHA256="$(manifest_field sha256)"
RECORDED_DIRTY="$(manifest_field source_dirty)"
RECORDED_COMMIT="$(manifest_field source_commit)"
# The manifest is a verification record, not trusted input. The only
# legitimate artifact name is the one build.sh writes, and the digest and
# dirty flag must be well-formed before either is used as a path or a gate.
EXPECTED_ARTIFACT="$APP_NAME-$APP_VERSION.zip"
if [ "$ARTIFACT" != "$EXPECTED_ARTIFACT" ]; then
    echo "Error: manifest artifact '$ARTIFACT' is not the expected '$EXPECTED_ARTIFACT'." >&2
    exit 1
fi
if [[ ! "$RECORDED_SHA256" =~ ^[0-9a-f]{64}$ ]]; then
    echo "Error: manifest sha256 is not a SHA-256 digest." >&2
    exit 1
fi
case "$RECORDED_DIRTY" in
    0|1) ;;
    *)
        echo "Error: manifest source_dirty must be 0 or 1: $RECORDED_DIRTY" >&2
        exit 1
        ;;
esac
if [ "$RECORDED_VERSION" != "$APP_VERSION" ]; then
    echo "Error: the packaged bundle is version $RECORDED_VERSION, not $APP_VERSION." >&2
    echo "Re-run ./build.sh from this checkout." >&2
    exit 1
fi
if [ "$RECORDED_DIRTY" = "1" ] && [ "$ALLOW_DIRTY_INSTALL" != "1" ]; then
    echo "Error: the packaged bundle was built from a dirty tree." >&2
    echo "Rebuild from a clean checkout, or set ALLOW_DIRTY_INSTALL=1." >&2
    exit 1
fi
if [ "$ALLOW_DIRTY_INSTALL" != "1" ]; then
    if ! HEAD_SHA="$(git rev-parse HEAD 2>/dev/null)"; then
        echo "Error: cannot identify HEAD (git rev-parse failed)." >&2
        exit 1
    fi
    if [ "$RECORDED_COMMIT" != "$HEAD_SHA" ]; then
        echo "Error: the packaged bundle was built from $RECORDED_COMMIT, not HEAD ($HEAD_SHA)." >&2
        echo "Re-run ./build.sh from this checkout." >&2
        exit 1
    fi
fi

artifact_path="$BUILD_DIR/$ARTIFACT"
if [ ! -f "$artifact_path" ] || [ -L "$artifact_path" ]; then
    echo "Error: the recorded artifact is missing or is not a regular file: $artifact_path" >&2
    exit 1
fi
actual_sha256="$(shasum -a 256 "$artifact_path" | awk '{print $1}')"
if [ "$actual_sha256" != "$RECORDED_SHA256" ]; then
    echo "Error: $artifact_path changed after ./build.sh created the manifest." >&2
    echo "Re-run ./build.sh." >&2
    exit 1
fi

# Snapshot the artifact before extracting. The public path can be replaced
# while this script runs; the snapshot is the copy the hash above describes.
artifact_snapshot="$workdir/artifact.zip"
cp "$artifact_path" "$artifact_snapshot"
if [ "$(shasum -a 256 "$artifact_snapshot" | awk '{print $1}')" != "$RECORDED_SHA256" ]; then
    echo "Error: $artifact_path changed while it was being snapshotted." >&2
    exit 1
fi

extract_dir="$workdir/extracted"
mkdir -p "$extract_dir"
# Refuse traversal or symlink members before extracting anything: ditto would
# otherwise write them wherever the member names say, before any bundle
# shape check below gets to run.
if ! python3 -c '
import sys
import zipfile

zf = zipfile.ZipFile(sys.argv[1])
for name in zf.namelist():
    parts = name.replace("\\", "/").split("/")
    if name.startswith("/") or ".." in parts:
        sys.exit("Error: artifact zip contains a traversal member: " + name)
    info = zf.getinfo(name)
    if (info.external_attr >> 16) & 0o170000 == 0o120000:
        sys.exit("Error: artifact zip contains a symbolic link member: " + name)
' "$artifact_snapshot"; then
    exit 1
fi
ditto -x -k "$artifact_snapshot" "$extract_dir"
bundle_path="$extract_dir/$APP_NAME.app"
plist_path="$bundle_path/Contents/Info.plist"
exe_path="$bundle_path/Contents/MacOS/$APP_NAME"
if [ ! -d "$bundle_path" ] || [ -L "$bundle_path" ] \
    || [ ! -f "$plist_path" ] || [ -L "$plist_path" ] \
    || [ ! -f "$exe_path" ] || [ -L "$exe_path" ] || [ ! -x "$exe_path" ]; then
    echo "Error: the packaged artifact does not contain a complete $APP_NAME.app bundle." >&2
    exit 1
fi

# Compare CFBundleVersion, which make_vdi_app writes raw, and also the short
# version string against the padded form ("1" becomes "1.0.0"): the short
# string is what Finder and sync_upstream.installed_tag read, so a bundle
# whose two version fields disagree must not pass either gate.
build_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleVersion' "$plist_path" 2>/dev/null || true)"
short_version="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleShortVersionString' "$plist_path" 2>/dev/null || true)"
padded_version="$APP_VERSION"
while [ "$(printf '%s' "$padded_version" | awk -F. '{print NF}')" -lt 3 ]; do
    padded_version="$padded_version.0"
done
bundle_name="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleName' "$plist_path" 2>/dev/null || true)"
identifier="$(/usr/libexec/PlistBuddy -c 'Print :CFBundleIdentifier' "$plist_path" 2>/dev/null || true)"
if [ "$build_version" != "$APP_VERSION" ] \
    || [ "$short_version" != "$padded_version" ] \
    || [ "$bundle_name" != "$APP_NAME" ] \
    || [ "$identifier" != "$BUNDLE_ID" ]; then
    echo "Error: the packaged bundle metadata does not match $APP_NAME $APP_VERSION." >&2
    exit 1
fi
verified_exe_sha256="$(shasum -a 256 "$exe_path" | awk '{print $1}')"
if ! codesign --verify --deep --strict "$bundle_path" >/dev/null 2>&1; then
    echo "Error: the packaged bundle has an invalid code signature." >&2
    exit 1
fi

installed_app="$INSTALL_DIR/$APP_NAME.app"
installed_exe="$installed_app/Contents/MacOS/$APP_NAME"

# Is the installed app running? Match the exact exe path as a fixed string
# first, then the bare process name: a .NET single-file apphost can re-exec
# under a different command line, and a regex path pattern would misread
# metacharacters in a custom INSTALL_DIR. A pgrep error (exit over 1) is
# fatal here, never silently read as "not running".
app_running() {
    # pgrep -F is pidfile mode on BSD/macOS, not fixed-string matching, so
    # the path check uses an escaped -f pattern instead. Status is captured
    # at each call site with the || idiom: reading $? after an if statement
    # always yields 0 and would hide pgrep errors entirely.
    escaped_exe=$(printf '%s' "$installed_exe" | sed 's/[\\.^$*+?()\[\]{}|]/\\&/g')
    pgrep_status=0
    pgrep -f "$escaped_exe" >/dev/null 2>&1 || pgrep_status=$?
    if [ "$pgrep_status" -gt 1 ]; then
        echo "Error: pgrep failed while checking for a running $APP_NAME." >&2
        exit 1
    fi
    if [ "$pgrep_status" -eq 0 ]; then
        return 0
    fi
    pgrep_status=0
    pgrep -x "$APP_NAME" >/dev/null 2>&1 || pgrep_status=$?
    if [ "$pgrep_status" -gt 1 ]; then
        echo "Error: pgrep failed while checking for a running $APP_NAME." >&2
        exit 1
    fi
    [ "$pgrep_status" -eq 0 ]
}

rollback_previous() {
    # Every step checked, and the backup moves outside the trap-cleaned
    # workdir first: a failed step must never delete the only previous copy.
    # The kept path is pid-unique inside INSTALL_DIR, sibling to the workdir,
    # so the EXIT trap cannot remove it while a restore is in flight.
    [ -d "$workdir/previous.app" ] || return 0
    echo "Restoring the previous bundle..." >&2
    kept_dir="$(mktemp -d "$INSTALL_DIR/.cv4pve-vdi-previous.XXXXXX")"
    kept="$kept_dir/previous.app"
    if ! mv "$workdir/previous.app" "$kept"; then
        echo "Error: could not set the previous bundle aside; it is still at $workdir/previous.app" >&2
        return 1
    fi
    if app_running; then
        echo "Error: $APP_NAME is running again, so the failed bundle was left in place." >&2
        echo "Previous bundle kept at $kept" >&2
        return 1
    fi
    if ! rm -rf "$installed_app"; then
        echo "Error: could not remove the failed bundle; previous bundle kept at $kept" >&2
        return 1
    fi
    if ! mv "$kept" "$installed_app"; then
        echo "Error: restore failed; previous bundle is at $kept" >&2
        return 1
    fi
    rmdir "$kept_dir" 2>/dev/null || true
    open "$installed_app" >/dev/null 2>&1 || true
    restored_started=0
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        if app_running; then
            restored_started=1
            break
        fi
        sleep 1
    done
    if [ "$restored_started" = "1" ]; then
        sleep 2
        app_running || restored_started=0
    fi
    if [ "$restored_started" != "1" ]; then
        echo "Error: restored bundle did not stay running at $installed_app" >&2
        return 1
    fi
    return 0
}

# Ask a running copy to quit gracefully. The swap must not move a bundle out
# from under a live process, and a signal would skip its own cleanup.
if app_running; then
    echo "Quitting the running $APP_NAME so it can be replaced..."
    osascript -e 'ignoring application responses' \
        -e "tell application id \"$BUNDLE_ID\" to quit" \
        -e 'end ignoring' >/dev/null 2>&1 || true
    for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
        app_running || break
        sleep 1
    done
    if app_running; then
        echo "Error: $APP_NAME is still running after a graceful quit request." >&2
        echo "Quit it from the Dock, then re-run ./install.sh." >&2
        exit 1
    fi
    quit_app=1
fi

# Back up the installed bundle first (rollback_previous restores from this
# copy if the relaunch check fails), then re-check the facts the swap depends
# on immediately before it: nothing relaunched under the old bundle during
# the quit wait or the backup copy, the extracted bytes are still the bytes
# that were verified, and the signature still verifies. The python guard
# passed below rechecks the running state once more inside the swap helper,
# immediately before the destination moves aside.
if [ -d "$installed_app" ]; then
    ditto "$installed_app" "$workdir/previous.app"
fi
if app_running; then
    echo "Error: $APP_NAME started again during the install." >&2
    echo "Quit it, then re-run ./install.sh." >&2
    exit 1
fi
if [ "$(shasum -a 256 "$exe_path" | awk '{print $1}')" != "$verified_exe_sha256" ]; then
    echo "Error: the extracted bundle changed during the install." >&2
    exit 1
fi
if ! codesign --verify --deep --strict "$bundle_path" >/dev/null 2>&1; then
    echo "Error: the extracted bundle no longer has a valid code signature." >&2
    exit 1
fi

# Recheck provenance immediately before the helper call. The quit wait and
# backup copy above took time; a commit, checkout edit, or VERSION change in
# that window must not swap in a bundle whose manifest no longer matches the
# tree this install claims to come from. The helper's own lock and
# before-swap guard cover the staging and swap window itself.
if [ "$ALLOW_DIRTY_INSTALL" != "1" ]; then
    if ! recheck_status="$(git status --porcelain 2>/dev/null)"; then
        echo "Error: cannot re-check the source checkout state (git status failed)." >&2
        exit 1
    fi
    if [ -n "$recheck_status" ]; then
        echo "Error: source tree changed during the install." >&2
        exit 1
    fi
    if ! recheck_head="$(git rev-parse HEAD 2>/dev/null)" \
        || [ "$recheck_head" != "$RECORDED_COMMIT" ]; then
        echo "Error: HEAD changed during the install." >&2
        exit 1
    fi
    if [ "$(< VERSION)" != "$APP_VERSION" ]; then
        echo "Error: VERSION changed during the install." >&2
        exit 1
    fi
fi

echo "Installing $APP_NAME $APP_VERSION to $INSTALL_DIR..."
install_status=0
python3 -c '
import re
import subprocess
import sys

sys.path.insert(0, ".")
import make_vdi_app

def guard():
    exe = sys.argv[3]
    for argv in (["pgrep", "-f", re.escape(exe)], ["pgrep", "-x", "cv4pve-vdi"]):
        result = subprocess.run(argv, capture_output=True)
        if result.returncode == 0:
            raise make_vdi_app.BundleError("cv4pve-vdi started again during install")
        if result.returncode > 1:
            raise make_vdi_app.BundleError("pgrep failed while checking for a running cv4pve-vdi")

make_vdi_app.install(sys.argv[1], sys.argv[2], before_swap=guard)
' "$bundle_path" "$INSTALL_DIR" "$installed_exe" || install_status=$?
if [ "$install_status" != "0" ]; then
    echo "Error: installation failed (exit $install_status); the previous bundle was kept by the swap helper." >&2
    echo "Relaunching the installed app..." >&2
    open "$installed_app" >/dev/null 2>&1 || true
    exit "$install_status"
fi
swap_committed=1

# Relaunch and confirm the installed copy stays up. A launch failure after a
# verified swap leaves the new bundle installed; report it as a failure
# instead of rolling back a bundle that passed every check above.
if ! open "$installed_app" >/dev/null 2>&1; then
    echo "Error: installed, but macOS did not launch it." >&2
    rollback_previous
    exit 1
fi
started=0
for _ in 1 2 3 4 5 6 7 8 9 10 11 12 13 14 15 16 17 18 19 20; do
    if app_running; then
        started=1
        break
    fi
    sleep 1
done
if [ "$started" = "1" ]; then
    sleep 2
    app_running || started=0
fi
if [ "$started" != "1" ]; then
    echo "Error: installed, but the app did not stay running after launch." >&2
    rollback_previous
    exit 1
fi

echo "=== Installed $APP_NAME $APP_VERSION to $INSTALL_DIR and relaunched ==="
