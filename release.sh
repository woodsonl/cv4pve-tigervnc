#!/bin/bash

# Exit immediately if any command fails.
set -euo pipefail

# Every path below is relative to the project, so run from the project root
# regardless of the caller's working directory.
cd "$(dirname "${BASH_SOURCE[0]}")"

SOURCE_DIR="$(pwd -P)"

# Publish-only release script. It expects the packaged artifact from a prior
# ./build.sh run, verifies it against the build manifest, then creates and
# pushes the v$VERSION tag and publishes a GitHub release on origin. It never
# pushes commits. RELEASE_DRY_RUN=1 runs every local and read-only GitHub
# check and stops before the tag push and the release creation.
#
# The bundle is ad hoc signed by make_vdi_app.py and cannot be notarized, so
# every release carries the Gatekeeper override notes. The signature state is
# printed in the notes instead of being hidden behind an unverified-release
# escape hatch.
#
# macOS only, like the tools it calls (ditto, codesign, PlistBuddy).

APP_NAME="cv4pve-vdi"
BUNDLE_ID="se.corsinvest.cv4pve-vdi"
APP_VERSION="$(< VERSION)"
if [[ ! "$APP_VERSION" =~ ^[0-9]+(\.[0-9]+){0,2}$ ]]; then
    echo "Error: VERSION must hold one to three dot-separated integers: $APP_VERSION" >&2
    exit 1
fi
TAG="v$APP_VERSION"

if [ "$(uname -s)" != "Darwin" ]; then
    echo "Error: release.sh is macOS-only (uname reports $(uname -s))." >&2
    exit 1
fi
for tool in ditto codesign; do
    if ! command -v "$tool" >/dev/null 2>&1; then
        echo "Error: required tool not found on PATH: $tool" >&2
        exit 1
    fi
done

BUILD_DIR="${BUILD_DIR:-.build}"
if [ -L "$BUILD_DIR" ]; then
    echo "Error: BUILD_DIR must not be a symbolic link: $BUILD_DIR" >&2
    exit 1
fi

RELEASE_DRY_RUN="${RELEASE_DRY_RUN:-0}"
case "$RELEASE_DRY_RUN" in
    0|1) ;;
    *)
        echo "Error: RELEASE_DRY_RUN must be 0 or 1." >&2
        exit 1
        ;;
esac

release_tmp="$(mktemp -d "${TMPDIR:-/tmp}/cv4pve-release.XXXXXX")"
cleanup_release() {
    rm -rf "$release_tmp"
    exec 8>&- 2>/dev/null || true
}
trap cleanup_release EXIT

# One release at a time for this checkout on this machine, so two runs cannot
# both pass the published-release check and race the tag and release creation.
release_lock_dir="${TMPDIR:-/tmp}/cv4pve-vdi-locks"
if [ -L "$release_lock_dir" ]; then
    echo "Error: release lock directory is a symbolic link: $release_lock_dir" >&2
    exit 1
fi
mkdir -p "$release_lock_dir"
if ! chmod 700 "$release_lock_dir"; then
    echo "Error: cannot restrict the release lock directory to this user: $release_lock_dir" >&2
    exit 1
fi
if [ "$(stat -f '%u' "$release_lock_dir")" != "$(id -u)" ] \
    || [ "$(stat -f '%Lp' "$release_lock_dir")" != "700" ]; then
    echo "Error: release lock directory is not private to this user: $release_lock_dir" >&2
    exit 1
fi
release_lock_id="$(printf '%s' "$SOURCE_DIR" | shasum -a 256 | awk '{print substr($1, 1, 16)}')"
exec 8>>"$release_lock_dir/$release_lock_id.lock"
if ! lockf -s -t 0 8; then
    echo "Error: another release is already running." >&2
    exit 1
fi

manifest="$BUILD_DIR/release-manifest"
if [ ! -f "$manifest" ] || [ -L "$manifest" ]; then
    echo "Error: $manifest is missing or is not a regular file." >&2
    echo "Run ./build.sh first; this script publishes existing artifacts only." >&2
    exit 1
fi

# Snapshot the manifest once and read every field from the snapshot, so a
# concurrent rebuild cannot mix fields across build generations.
manifest_snapshot="$release_tmp/release-manifest"
cp "$manifest" "$manifest_snapshot"
chmod 0400 "$manifest_snapshot"
manifest="$manifest_snapshot"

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
RECORDED_SOURCE_COMMIT="$(manifest_field source_commit)"
RECORDED_DIRTY="$(manifest_field source_dirty)"
RECORDED_SOURCE="$(manifest_field source)"
# The manifest is a verification record, not trusted input. The only
# legitimate artifact name is the one build.sh writes.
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
if [ "$RECORDED_DIRTY" != "0" ]; then
    echo "Error: the packaged artifact was built from a dirty tree." >&2
    echo "Rebuild from the clean release commit, then re-run." >&2
    exit 1
fi
# A release publishes the pinned upstream wrap under its version tag. An
# override build is a local snapshot however clean its tree was, so it does
# not pass this gate: rebuild without CV4PVE_VDI_BINARY first.
if [ "$RECORDED_SOURCE" != "upstream:$APP_VERSION" ]; then
    echo "Error: the packaged artifact source is '$RECORDED_SOURCE'," >&2
    echo "not the pinned upstream release 'upstream:$APP_VERSION'." >&2
    echo "Rebuild without CV4PVE_VDI_BINARY, then re-run." >&2
    exit 1
fi

artifact_path="$BUILD_DIR/$ARTIFACT"
if [ ! -f "$artifact_path" ] || [ -L "$artifact_path" ]; then
    echo "Error: the recorded artifact is missing or is not a regular file: $artifact_path" >&2
    echo "Run ./build.sh first." >&2
    exit 1
fi
if [ "$RECORDED_VERSION" != "$APP_VERSION" ]; then
    echo "Error: the packaged artifact was built as version $RECORDED_VERSION, not $APP_VERSION." >&2
    echo "Re-run ./build.sh from this checkout." >&2
    exit 1
fi
actual_sha256="$(shasum -a 256 "$artifact_path" | awk '{print $1}')"
if [ "$actual_sha256" != "$RECORDED_SHA256" ]; then
    echo "Error: $artifact_path changed after ./build.sh created the manifest." >&2
    echo "Re-run ./build.sh." >&2
    exit 1
fi

# A release must be traceable to one commit: clean tree, HEAD is the manifest
# source, and HEAD is already the tip of its branch on origin (checked below
# once the repository is known). This script pushes only the release tag.
if ! worktree_status="$(git status --porcelain 2>/dev/null)"; then
    echo "Error: cannot determine whether the working tree is clean." >&2
    exit 1
fi
if [ -n "$worktree_status" ]; then
    echo "Error: the working tree is dirty; a release must be traceable to a commit." >&2
    echo "Commit or restore the changes, rebuild, then re-run." >&2
    exit 1
fi
BRANCH="$(git symbolic-ref --short -q HEAD || true)"
if [ -z "$BRANCH" ]; then
    echo "Error: HEAD is detached; a release tag must point at a branch commit on origin." >&2
    exit 1
fi
HEAD_SHA="$(git rev-parse HEAD)"
if [ "$RECORDED_SOURCE_COMMIT" != "$HEAD_SHA" ]; then
    echo "Error: the packaged artifact was built from $RECORDED_SOURCE_COMMIT, not HEAD ($HEAD_SHA)." >&2
    echo "Re-run ./build.sh from this commit." >&2
    exit 1
fi

# Validate and upload one private snapshot. The public artifact path can be
# replaced while this script is running; no later step reads it again.
asset="$release_tmp/$EXPECTED_ARTIFACT"
cp "$artifact_path" "$asset"
if [ "$(shasum -a 256 "$asset" | awk '{print $1}')" != "$RECORDED_SHA256" ]; then
    echo "Error: $artifact_path changed while it was being snapshotted." >&2
    exit 1
fi

extract_dir="$release_tmp/extracted"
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
' "$asset"; then
    exit 1
fi
ditto -x -k "$asset" "$extract_dir"
bundle_path="$extract_dir/$APP_NAME.app"
plist_path="$bundle_path/Contents/Info.plist"
exe_path="$bundle_path/Contents/MacOS/$APP_NAME"
if [ ! -d "$bundle_path" ] || [ -L "$bundle_path" ] \
    || [ ! -f "$plist_path" ] || [ -L "$plist_path" ] \
    || [ ! -f "$exe_path" ] || [ -L "$exe_path" ] || [ ! -x "$exe_path" ]; then
    echo "Error: the packaged artifact does not contain a complete $APP_NAME.app bundle." >&2
    exit 1
fi
# Compare CFBundleVersion, which make_vdi_app writes raw. The short version
# string is padded to three components, so a one- or two-component VERSION
# would never match it byte for byte.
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
if ! codesign --verify --deep --strict "$bundle_path" >/dev/null 2>&1; then
    echo "Error: the packaged bundle has an invalid code signature." >&2
    exit 1
fi

# Release notes come from the changelog: every release is documented there, so
# the entry must exist for this version.
notes_file="$release_tmp/release-notes-$APP_VERSION.md"
changelog_snapshot="$release_tmp/CHANGELOG.md"
git show "$HEAD_SHA:CHANGELOG.md" > "$changelog_snapshot"
awk -v header="## [$APP_VERSION] - " '
    index($0, header) == 1 { found = 1; next }
    found && /^## / { exit }
    found { print }
' "$changelog_snapshot" > "$notes_file"
if [ ! -s "$notes_file" ]; then
    echo "Error: CHANGELOG.md has no section for version $APP_VERSION." >&2
    echo "Add the release entry first; every release is documented there." >&2
    exit 1
fi

# The bundle is ad hoc signed, so macOS blocks the first launch of a
# downloaded copy. Carry the one-time override with the notes.
cat >> "$notes_file" <<NOTES

---

### Installing this build

Open \`$EXPECTED_ARTIFACT\`, unzip it, and move **$APP_NAME** to **Applications**.
This build is **unsigned** (ad hoc), so macOS blocks the first launch.
Override it once:

- **Finder**: right-click **$APP_NAME** → **Open** → **Open**.
- **System Settings** → **Privacy & Security** → **Open Anyway** next to the
  blocked-app notice.

SHA-256 of the zip as built: \`$RECORDED_SHA256\`
NOTES

command -v gh >/dev/null 2>&1 || {
    echo "Error: the GitHub CLI (gh) is not installed." >&2
    echo "Install it from https://cli.github.com/ and run 'gh auth login'." >&2
    exit 1
}
if [ -n "${GH_HOST:-}" ] && [ "$GH_HOST" != "github.com" ]; then
    echo "Error: GH_HOST must be github.com for a github.com origin." >&2
    exit 1
fi
export GH_HOST=github.com
gh auth status --hostname github.com >/dev/null 2>&1 || {
    echo "Error: gh is not authenticated. Run 'gh auth login' first." >&2
    exit 1
}

# Let gh resolve the repository from the checkout instead of hand-parsing the
# origin URL syntaxes. GH_REPO is unset for the derivation itself: gh honors
# it as a repository override, so deriving with it set would make the guard
# below circular. The guard still catches an environment that points gh at a
# different repository than this checkout resolves to.
GH_REPO_VALUE="$(env -u GH_REPO gh repo view --json nameWithOwner -q .nameWithOwner 2>/dev/null)" || GH_REPO_VALUE=""
if [ -z "$GH_REPO_VALUE" ]; then
    echo "Error: cannot derive an owner/repo from this checkout (gh repo view failed)." >&2
    exit 1
fi
if [ -n "${GH_REPO:-}" ] \
    && [ "$GH_REPO" != "$GH_REPO_VALUE" ] \
    && [ "$GH_REPO" != "github.com/$GH_REPO_VALUE" ]; then
    echo "Error: GH_REPO ($GH_REPO) does not match this checkout ($GH_REPO_VALUE)." >&2
    exit 1
fi
export GH_REPO="github.com/$GH_REPO_VALUE"

REMOTE_SHA="$(gh api "repos/$GH_REPO_VALUE/git/ref/heads/$BRANCH" --jq '.object.sha' 2>/dev/null)" || {
    echo "Error: cannot read origin/$BRANCH from GitHub repository $GH_REPO_VALUE." >&2
    exit 1
}
if [ "$REMOTE_SHA" != "$HEAD_SHA" ]; then
    echo "Error: HEAD ($HEAD_SHA) is not the tip of origin/$BRANCH." >&2
    echo "Push the release commit to origin first; this script pushes only the release tag." >&2
    exit 1
fi

# A lookup failure is not absence. Distinguish a real 404 from auth, network,
# or server errors, and abort on the latter instead of treating them as
# "no release" or "no tag".
is_not_found() {
    grep -qiE 'HTTP 404|not found' "$1"
}

release_err="$release_tmp/gh-release.err"
resume_upload=0

# Classify the release state for TAG from gh's structured fields: a draft or
# prerelease is refused outright, a published release carrying our asset is
# refused as immutable, and a published release missing the asset is the one
# resumable state. Called again immediately before upload or create, because
# another actor can change the state while this script works.
check_release_state() {
    local state_tsv rel_draft rel_prerelease rel_assets
    if state_tsv="$(gh release view "$TAG" --repo "$GH_REPO_VALUE" --json assets,isDraft,isPrerelease --jq '[.isDraft, .isPrerelease, ([.assets[].name] | join(","))] | @tsv' 2>"$release_err")"; then
        IFS="$(printf '\t')" read -r rel_draft rel_prerelease rel_assets <<EOF
$state_tsv
EOF
        if [ "$rel_draft" = "true" ]; then
            echo "Error: release $TAG already exists on $GH_REPO_VALUE as an unpublished draft." >&2
            echo "Publish or delete that draft on GitHub, then re-run." >&2
            exit 1
        fi
        if [ "$rel_prerelease" = "true" ]; then
            echo "Error: release $TAG already exists on $GH_REPO_VALUE as a prerelease." >&2
            echo "A published release is immutable; to release new work, move VERSION" >&2
            echo "with sync_upstream.py or by hand, commit, rebuild, and re-run." >&2
            exit 1
        fi
        case ",$rel_assets," in
            *",$EXPECTED_ARTIFACT,"*)
                echo "Error: release $TAG is already published on $GH_REPO_VALUE." >&2
                echo "A published release is immutable; to release new work, move VERSION" >&2
                echo "with sync_upstream.py or by hand, commit, rebuild, and re-run." >&2
                exit 1
                ;;
            *)
                resume_upload=1
                ;;
        esac
    elif is_not_found "$release_err"; then
        resume_upload=0
    else
        echo "Error: cannot check whether release $TAG exists (gh release view failed):" >&2
        cat "$release_err" >&2
        exit 1
    fi
}
check_release_state

tag_err="$release_tmp/gh-tag.err"
tag_record="$(gh api "repos/$GH_REPO_VALUE/git/ref/tags/$TAG" \
    --jq '.object | [.type, .sha] | @tsv' 2>"$tag_err")" || tag_record=""
if [ -n "$tag_record" ]; then
    read -r tag_type REMOTE_TAG_SHA <<< "$tag_record"
    tag_depth=0
    while [ "$tag_type" = "tag" ] && [ "$tag_depth" -lt 8 ]; do
        tag_record="$(gh api "repos/$GH_REPO_VALUE/git/tags/$REMOTE_TAG_SHA" \
            --jq '.object | [.type, .sha] | @tsv' 2>"$tag_err")" || {
            echo "Error: cannot resolve annotated tag $TAG on origin." >&2
            exit 1
        }
        read -r tag_type REMOTE_TAG_SHA <<< "$tag_record"
        tag_depth=$((tag_depth + 1))
    done
    if [ "$tag_type" != "commit" ] || [ "$REMOTE_TAG_SHA" != "$HEAD_SHA" ]; then
        echo "Error: tag $TAG on origin does not point at HEAD ($HEAD_SHA)." >&2
        exit 1
    fi
elif ! is_not_found "$tag_err"; then
    echo "Error: cannot check whether tag $TAG exists on origin (gh api failed):" >&2
    cat "$tag_err" >&2
    exit 1
fi

# Validate a stale local tag before the dry-run exit, so a dry run runs every
# check the real run performs. Creating and pushing the tag stay after it.
if git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
    local_tag_sha="$(git rev-parse "$TAG^{commit}")"
    if [ "$local_tag_sha" != "$HEAD_SHA" ]; then
        echo "Error: local tag $TAG points to $local_tag_sha, not HEAD ($HEAD_SHA)." >&2
        echo "Move or delete the stale tag, then re-run." >&2
        exit 1
    fi
fi

# The GitHub lookups above took time. Re-check the tree and HEAD before
# acting: an edit landing in that window must not publish under the captured
# commit's provenance.
if ! final_status="$(git status --porcelain 2>/dev/null)"; then
    echo "Error: cannot determine whether the working tree is still clean." >&2
    exit 1
fi
if [ -n "$final_status" ]; then
    echo "Error: the working tree changed during the release checks." >&2
    echo "Restore it, rebuild, and re-run." >&2
    exit 1
fi
if ! final_head="$(git rev-parse HEAD 2>/dev/null)" \
    || [ "$final_head" != "$HEAD_SHA" ]; then
    echo "Error: HEAD changed during the release checks." >&2
    exit 1
fi

# Re-classify the release state immediately before acting on it, then
# re-hash the private snapshot. Either can have changed while the tag
# lookups above ran.
check_release_state

# The GitHub lookups above can take a while. Re-hash the private snapshot
# right before it is uploaded, so the bytes published are the bytes verified.
if [ "$(shasum -a 256 "$asset" | awk '{print $1}')" != "$RECORDED_SHA256" ]; then
    echo "Error: the release snapshot changed during the GitHub checks." >&2
    exit 1
fi

if [ "$RELEASE_DRY_RUN" = "1" ]; then
    if [ "$resume_upload" = "1" ]; then
        echo "Dry run: would resume release $TAG on $GH_REPO_VALUE by uploading $EXPECTED_ARTIFACT"
    else
        echo "Dry run: would publish release $TAG on $GH_REPO_VALUE"
    fi
    echo "  commit:  $HEAD_SHA"
    echo "  artifact: $artifact_path (sha256 $RECORDED_SHA256)"
    echo "  notes:   CHANGELOG.md section [$APP_VERSION] plus install notes"
    exit 0
fi

if [ "$resume_upload" = "1" ]; then
    if gh release upload "$TAG" "$asset" --repo "$GH_REPO_VALUE"; then
        echo "=== Release $TAG upload resumed on $GH_REPO_VALUE ==="
        exit 0
    fi
    echo "Error: resuming release $TAG failed." >&2
    echo "The packaged artifact remains at '$artifact_path'." >&2
    exit 1
fi

if [ -z "$tag_record" ]; then
    if ! git rev-parse -q --verify "refs/tags/$TAG" >/dev/null 2>&1; then
        git tag "$TAG" "$HEAD_SHA"
    fi
    echo "Creating and pushing release tag $TAG at $HEAD_SHA..."
    git push origin "refs/tags/$TAG"
fi

if gh release create "$TAG" \
    --verify-tag \
    --title "cv4pve-tigervnc $APP_VERSION" \
    --notes-file "$notes_file" \
    "$asset"; then
    echo "=== Release $TAG published to $GH_REPO_VALUE ==="
else
    echo "Error: creating release $TAG failed." >&2
    echo "The original packaged artifact remains at '$artifact_path'." >&2
    exit 1
fi
