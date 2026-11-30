#!/usr/bin/env python3
"""Wrap a cv4pve-vdi single-file binary in a macOS .app bundle.

Upstream ships cv4pve-vdi for macOS as a bare Mach-O executable. macOS
launches a bare unix executable through Terminal, so double-clicking it
(or `open`-ing it) parks a terminal window for the life of the app, and
LaunchServices shows a generic icon. A .app bundle fixes both: the
executable runs directly, and the bundle carries an icon.

Usage:
    ./make_vdi_app.py --binary /path/to/cv4pve-vdi --icon /path/to/icon.svg
    ./make_vdi_app.py --binary /path/to/cv4pve-vdi --install

The icon source may be .svg (rasterized with ImageMagick when present),
.png, or a prebuilt .icns. Without any icon the bundle still fixes the
Terminal window; macOS just shows the generic app icon.

Each rebuild gets a new ad-hoc signature identity, so macOS re-prompts for
any privacy permission (screen recording, accessibility) granted to the app.

Stdlib only; macOS only (iconutil, sips, codesign).
"""

import argparse
import contextlib
import os
import plistlib
import shutil
import struct
import subprocess
import sys
import tempfile

APP_NAME = "cv4pve-vdi"
BUNDLE_ID = "se.corsinvest.cv4pve-vdi"
# The version the wrapped binary reports in its own window title; kept in
# the plist only for Finder/Get Info display.
DEFAULT_VERSION = "1.8.0"

# Transient names used while swapping a bundle into place. Every one of them
# is <prefix><mark><kind>.<pid>, i.e. cv4pve-vdi.app.swap.old.4242.
#
# The prefix alone is not enough to identify this tool's scratch, because the
# sweep runs against a shared destination (/Applications by default) and a
# person who keeps dated copies of an app writes exactly the shape a loose
# match would claim: cv4pve-vdi.app.old.20261130. So the mark is required as
# well, and a name only counts as scratch if it carries the mark, a known kind,
# and a pid in the range a macOS pid can actually take. A human's backup fails
# on the mark before any of that matters. The real bundle is "cv4pve-vdi.app",
# which carries nothing after the extension, so it can never match either.
_SCRATCH_PREFIX = APP_NAME + ".app."
_SCRATCH_MARK = "swap."
_ICON_EXTS = (".icns", ".svg", ".png")

# iconutil's required names: (filename, pixel size). Every base size and its
# double-resolution partner must exist or iconutil refuses the set, and an
# unrecognised filename is skipped without a warning, which silently drops
# that representation from the .icns. The partner suffix is assembled rather
# than spelled out because the literal filename matches the email pattern that
# this project's tooling redacts in transit, and a redacted name is a silently
# wrong iconset.
_RETINA = "@" + "2x"
_ICON_BASE_PX = (16, 32, 128, 256, 512)


def _iconset_entries():
    entries = []
    for px in _ICON_BASE_PX:
        entries.append((f"icon_{px}x{px}.png", px))
        entries.append((f"icon_{px}x{px}{_RETINA}.png", px * 2))
    return entries


ICONSET_SIZES = _iconset_entries()
# The largest iconset member, so it is also the size an .svg is rasterized
# to once before being stepped down.
_ICON_MAX_PX = max(px for _, px in ICONSET_SIZES)


class BundleError(Exception):
    pass


def _check_version(version):
    """Reject a version that cannot be written to the plist.

    plistlib's XML writer raises ValueError on any character outside the
    document's legal range, and main() only catches BundleError and OSError,
    so such a --version would print a traceback instead of the tool's one
    error: line. Checking inside plist_dict keeps the contract for library
    callers as well as the CLI, and it runs before the bundle is signed or
    published, so a bad version never leaves a half-built bundle in place.
    """
    if not version or not all(0x20 <= ord(c) < 0x7F for c in version):
        raise BundleError(
            "--version must be a non-empty printable ASCII string: "
            f"{version!r}")
    return version


def plist_dict(version, has_icon=True):
    """Build the Info.plist mapping. CFBundleIconFile is only present when an
    icon was actually bundled: LaunchServices falls back to the generic icon
    when the key is absent, but shows a broken icon when it names a file that
    is not there."""
    version = _check_version(version)
    d = {
        "CFBundleName": APP_NAME,
        "CFBundleExecutable": APP_NAME,
        "CFBundleIdentifier": BUNDLE_ID,
        "CFBundleInfoDictionaryVersion": "6.0",
        "CFBundlePackageType": "APPL",
        "CFBundleShortVersionString": version,
        "CFBundleVersion": version,
        "LSMinimumSystemVersion": "11.0",
        "NSHighResolutionCapable": True,
    }
    if has_icon:
        d["CFBundleIconFile"] = "AppIcon"
    return d


def _run(argv):
    proc = subprocess.run(argv, check=False, capture_output=True, text=True)
    if proc.returncode != 0:
        # The toolchain's stderr is multi-line; every failure in this tool is
        # one line beginning "error:", so the detail is flattened here rather
        # than spilling three lines out of a one-line contract.
        detail = " ".join(proc.stderr.split())[:200]
        raise BundleError(
            f"{argv[0]} failed ({proc.returncode})"
            + (f": {detail}" if detail else ""))
    return proc


def _have(tool):
    return shutil.which(tool) is not None


# XNU caps process ids at PID_MAX (99999) and wraps allocation there, so no pid
# this tool can tag into a scratch name ever exceeds it.
_MAX_PID = 99999

# The three kinds of scratch entry, each tagged with the pid of the run that
# made it so a sweep can tell its own in-flight work from another's.
_SCRATCH_KINDS = ("new", "old", "stage")


def _owner_pid(entry):
    """The pid tagged into one of this tool's scratch names, else None.

    The name must carry the mark, a known kind, and ASCII digits in the range a
    macOS pid can take. Each part earns its place. The mark excludes a person's
    own dated or numbered copies (cv4pve-vdi.app.old.20261130, or the very
    plausible cv4pve-vdi.app.old.1 for "first backup"). The range check is what
    keeps the CLI's error contract: str.isdigit() is True for non-ASCII digits
    like a superscript two, so an unguarded int() raises ValueError, and a tag
    above the pid ceiling makes os.kill raise OverflowError. Neither is a
    BundleError or OSError, so either would escape main() as a traceback."""
    rest = entry[len(_SCRATCH_PREFIX):] if entry.startswith(
        _SCRATCH_PREFIX) else None
    if rest is None or not rest.startswith(_SCRATCH_MARK):
        return None
    rest = rest[len(_SCRATCH_MARK):]
    for kind in _SCRATCH_KINDS:
        if rest.startswith(kind + "."):
            tag = rest[len(kind) + 1:].split(".", 1)[0]
            if tag.isascii() and tag.isdigit():
                pid = int(tag)
                if 1 <= pid <= _MAX_PID:
                    return pid
    return None


def _is_scratch_name(entry):
    """True only for names this tool itself creates while swapping.

    Recognition is by exact shape rather than by elimination: the prefix, the
    mark, a known kind, and a plausible owner pid. Everything else in a shared
    destination, including the real bundle (cv4pve-vdi.app, nothing after the
    extension) and a person's dated backups, is not scratch and is never
    touched."""
    return _owner_pid(entry) is not None


def _pid_alive(pid):
    """Whether a process with this pid exists. Signal 0 performs the
    permission/existence check without delivering anything; ProcessLookupError
    means the owner is gone. A live process is never killed by this tool, so a
    recycled pid only leaves litter behind. Callers pass a pid already bounded
    to 1.._MAX_PID, so os.kill cannot overflow and cannot signal a group."""
    try:
        os.kill(pid, 0)
    except ProcessLookupError:
        return False
    except OSError:
        # EPERM: the pid exists but belongs to another user.
        return True
    return True


def _scratch_name(kind, pid=None):
    """The bare name of a scratch entry of this kind, owned by pid (default:
    this process). The single place the shape is defined, so the sweep's
    predicate and the code that writes the names cannot drift apart."""
    return (_SCRATCH_PREFIX + _SCRATCH_MARK + kind + "."
            + str(os.getpid() if pid is None else pid))


def _owned_by_live_other_process(entry):
    """Whether a scratch name belongs to a run other than this one that is
    still alive. Both the restore branch and the delete branch of the sweep
    must spare such an entry: consuming or removing a live run's staging copy
    or backup would break that run mid-swap."""
    owner = _owner_pid(entry)
    return (owner is not None and owner != os.getpid()
            and _pid_alive(owner))


def _is_backup_name(entry):
    """True for the moved-aside copy _swap_in makes, not the staged copy."""
    return (_is_scratch_name(entry)
            and entry[len(_SCRATCH_PREFIX) + len(_SCRATCH_MARK):]
            .startswith("old."))


def _sweep_stale(parent, dest=None):
    """Clear swap-scratch left by a run that died mid-swap.

    A leftover backup is only garbage once something is installed at dest. With
    nothing at dest, the newest backup is the last working copy of the app, so
    it is renamed back rather than deleted: a run killed by a signal that
    Python cannot intercept (SIGKILL, a power loss) between moving the old
    bundle aside and renaming the new one into place would otherwise lose the
    app the user already had, because the next run would sweep it away.

    Only names with a dead or absent owner are touched. A name tagged with a
    live pid belongs to a run in flight, and both branches below must spare it:
    the delete branch would remove its staging copy, and the restore branch
    would consume its backup and then publish a bundle over its work.
    """
    try:
        entries = os.listdir(parent)
    except OSError:
        return
    backups = []
    for entry in entries:
        if not _is_backup_name(entry) or _owned_by_live_other_process(entry):
            continue
        # The stat is a second lookup after listdir, so the entry can vanish or
        # be a dangling symlink by the time we look at it. Such a candidate is
        # simply not a restore source; ordering the rest by mtime still works.
        try:
            mtime = os.stat(os.path.join(parent, entry)).st_mtime
        except OSError:
            continue
        backups.append((mtime, entry))
    backups.sort(reverse=True)
    keep = set()
    if dest is not None and backups and not os.path.exists(dest):
        newest = backups[0][1]
        try:
            os.rename(os.path.join(parent, newest), dest)
        except OSError as exc:
            # The restore is the whole point of this branch. Saying it worked
            # and then deleting the remaining backups would leave the user
            # with nothing at all, so report the failure and leave every
            # candidate intact for the next run or a manual rename.
            sys.stderr.write(
                "warning: a previous build or install was interrupted "
                f"mid-swap and the last bundle could not be restored ({exc}); "
                f"{len(backups)} candidate(s) left under scratch names in "
                f"{parent}\n")
            return
        sys.stderr.write(
            "warning: a previous build or install was interrupted mid-swap; "
            "the last complete bundle was restored before continuing\n")
        keep.add(newest)
    for entry in entries:
        if entry in keep or not _is_scratch_name(entry):
            continue
        if _owned_by_live_other_process(entry):
            continue
        shutil.rmtree(os.path.join(parent, entry), ignore_errors=True)


def _swap_in(staged, dest):
    """Rename staged onto dest, keeping the previous dest recoverable.

    The old copy is moved aside rather than deleted, so a failure partway
    through (a rename that cannot complete, Ctrl-C) rolls back to the bundle
    that was already working instead of leaving nothing at dest.
    """
    backup = None
    try:
        if os.path.exists(dest):
            backup = os.path.join(os.path.dirname(dest),
                                  _scratch_name("old"))
            with contextlib.suppress(OSError):
                shutil.rmtree(backup, ignore_errors=True)
            # Inside the try: an interrupt landing right after this rename,
            # before the one below, would otherwise leave dest absent with the
            # only working copy under a scratch name and no rollback run.
            os.rename(dest, backup)
        os.rename(staged, dest)
    except BaseException:
        # Includes KeyboardInterrupt: an interrupt during the swap must not
        # cost the user the app they were already running. A backup that exists
        # while dest does not means the move-aside completed and the commit
        # did not, so the backup is the bundle to put back.
        if backup is not None and os.path.exists(backup) \
                and not os.path.exists(dest):
            with contextlib.suppress(OSError):
                os.rename(backup, dest)
        raise
    if backup is not None:
        shutil.rmtree(backup, ignore_errors=True)


def _icon_kind(icon_src):
    """Return 'icns', 'svg', or 'png' from the extension, or raise.

    Dispatch is on an explicit set rather than a fallback branch, so a file
    with no extension or an unsupported one is refused instead of being fed
    to a rasterizer that would misreport the cause."""
    ext = os.path.splitext(icon_src)[1].lower()
    if ext not in _ICON_EXTS:
        raise BundleError(
            f"unsupported icon type: {icon_src} "
            "(use .svg, .png, or a prebuilt .icns)")
    return ext[1:]


def _stage_icon(icon_src, workdir):
    """Copy the icon into workdir under a fixed name and return that path.

    ImageMagick reads coder prefixes out of bare filenames (`msl:` is a write
    primitive) and treats a leading `-` as an option, so the path handed to it
    must not come from user input."""
    ext = os.path.splitext(icon_src)[1].lower()
    staged = os.path.join(workdir, "icon-src" + ext)
    shutil.copyfile(icon_src, staged)
    return staged


def _icns_entries(path):
    """Count the entries in an ICNS container, excluding the 'info' metadata
    entry.

    Walks the table the way iconutil writes it: an 8-byte container header
    followed by 8-byte (fourcc, length) entries, stopping at the first entry
    whose length does not fit the file. This deliberately does not validate the
    fourccs. The realistic bad inputs are a wrong format (caught by the magic),
    a truncated file (caught by the header length), and a container with no
    entries at all (caught here); a file with sound framing and invented
    fourccs is not something this tool's inputs produce, since an .icns here is
    either the user's own or iconutil's output."""
    with open(path, "rb") as fh:
        data = fh.read()
    count = 0
    offset = 8
    while offset + 8 <= len(data):
        fourcc = data[offset:offset + 4].decode("latin1")
        length = struct.unpack(">I", data[offset + 4:offset + 8])[0]
        if length < 8 or offset + length > len(data):
            break
        if fourcc != "info":
            count += 1
        offset += length
    return count


def _require_icns_magic(path):
    """Refuse a file that is not ICNS, is truncated, or carries no image.

    A PNG or JPEG renamed .icns would otherwise land in the bundle and render
    as a broken icon, with the plist pointing at it. Checking the header alone
    is not enough: an eight-byte file whose header declares a total length of
    eight is a valid ICNS container with zero representations, which macOS
    renders as a broken icon just as surely."""
    with open(path, "rb") as fh:
        head = fh.read(8)
    if len(head) < 8 or head[:4] != b"icns":
        raise BundleError(f"not an ICNS file: {path}")
    declared = struct.unpack(">I", head[4:8])[0]
    actual = os.path.getsize(path)
    if declared != actual:
        raise BundleError(
            f"ICNS is truncated or corrupt ({path}: header declares "
            f"{declared} bytes, file is {actual})")
    if not _icns_entries(path):
        raise BundleError(
            f"ICNS contains no image representation: {path}")


def build_icns(icon_src, workdir):
    """Return the path to an .icns built from icon_src (.icns/.svg/.png)."""
    kind = _icon_kind(icon_src)
    if kind == "icns":
        _require_icns_magic(icon_src)
        dest = os.path.join(workdir, "AppIcon.icns")
        shutil.copy2(icon_src, dest)
        return dest
    iconset = os.path.join(workdir, "AppIcon.iconset")
    os.makedirs(iconset, exist_ok=True)
    if kind == "svg":
        if not _have("magick"):
            raise BundleError(
                "an .svg icon needs ImageMagick (brew install imagemagick) "
                "or pass a .png/.icns instead")
        # Rasterize once, square, at the largest size needed. -density is
        # applied before -resize, so scaling it per output would let an SVG
        # with a large declared physical size ask ImageMagick for a raster
        # orders of magnitude bigger than the icon. -extent pads a non-square
        # source to square instead of handing iconutil skewed members.
        src = os.path.join(workdir, "base.png")
        _run(["magick", "-background", "none", "-density", "96",
              _stage_icon(icon_src, workdir),
              "-resize", f"{_ICON_MAX_PX}x{_ICON_MAX_PX}",
              "-gravity", "center",
              "-extent", f"{_ICON_MAX_PX}x{_ICON_MAX_PX}", src])
    else:
        src = _stage_icon(icon_src, workdir)
    for name, px in ICONSET_SIZES:
        # -Z fits the source inside px while preserving its aspect ratio, then
        # -p pads to exactly px x px. -z alone forces both dimensions and
        # stretches non-square art; -p alone pads without scaling, which would
        # leave a small source undersized and iconutil refusing the set.
        dest = os.path.join(iconset, name)
        shutil.copy2(src, dest)
        _run(["sips", "-Z", str(px), dest])
        _run(["sips", "-p", str(px), str(px), dest])
    out = os.path.join(workdir, "AppIcon.icns")
    _run(["iconutil", "-c", "icns", iconset, "-o", out])
    return out


def build_bundle(binary, out_dir, icon_src=None, version=DEFAULT_VERSION):
    """Create <out_dir>/cv4pve-vdi.app around the given binary.

    Returns the bundle path. An existing bundle at that path is replaced.

    The bundle is assembled in a scratch directory beside the target and
    renamed into place, so a failure (a bad icon, an interrupt, a full disk)
    leaves the previous bundle intact and never leaves a plist-less directory
    where the app used to be. It also means the source binary is copied before
    anything is removed, so re-wrapping a binary that lives inside an existing
    bundle is safe.
    """
    # Recover an interrupted previous swap before validating the source. A
    # rewrap commonly points --binary at the executable inside the existing
    # bundle, and if a previous run was killed between its two renames that
    # executable is sitting in the moved-aside backup. Checking the source
    # first would fail the "binary not found" test and never reach the
    # recovery that would have put it back.
    os.makedirs(out_dir, exist_ok=True)
    bundle = os.path.join(out_dir, APP_NAME + ".app")
    _sweep_stale(out_dir, bundle)
    if not os.path.isfile(binary) or not os.access(binary, os.X_OK):
        raise BundleError(f"binary not found or not executable: {binary}")
    with tempfile.TemporaryDirectory(
            dir=out_dir,
            prefix=_scratch_name("stage") + ".") as stage:
        contents = os.path.join(stage, "Contents")
        os.makedirs(os.path.join(contents, "MacOS"))
        os.makedirs(os.path.join(contents, "Resources"))

        exe = os.path.join(contents, "MacOS", APP_NAME)
        shutil.copy2(binary, exe)
        # copy2 carries the source's mode bits; a setuid or group-writable
        # source must not be reproduced inside an app bundle.
        os.chmod(exe, 0o755)

        has_icon = False
        if icon_src:
            # The icon is built in its own scratch dir: its intermediates
            # (base.png, AppIcon.iconset) must not land in the bundle root,
            # where codesign rejects them as unsealed contents. It sits inside
            # the build stage rather than beside it, so a run killed during
            # conversion leaves nothing the next sweep cannot recognise: the
            # stage's own scratch entry carries the intermediates with it.
            icon_work = os.path.join(stage, ".icon-work")
            os.makedirs(icon_work)
            built = build_icns(icon_src, icon_work)
            shutil.copy2(built, os.path.join(contents, "Resources",
                                             "AppIcon.icns"))
            shutil.rmtree(icon_work, ignore_errors=True)
            has_icon = True

        with open(os.path.join(contents, "Info.plist"), "wb") as fh:
            plistlib.dump(plist_dict(version, has_icon), fh)

        # TemporaryDirectory creates the stage 0700, and _swap_in renames that
        # directory into place, so without this the published bundle is
        # owner-only: Finder and the desktop user cannot traverse into
        # Contents/MacOS. A root-run --install would otherwise "succeed" while
        # leaving an app the logged-in user cannot open.
        _make_traversable(stage)

        # Ad-hoc signature: Gatekeeper accepts locally built bundles for the
        # building user; a hardened-runtime Developer ID is not available here.
        # --force is required because the copied binary already carries the
        # signature from its own build. codesign only exists on macOS; skip it
        # elsewhere (the bundle is a macOS-only artifact, but the module is
        # imported by the suite on Linux).
        if _have("codesign"):
            _run(["codesign", "--force", "--sign", "-", stage])
        _swap_in(stage, bundle)

    _warn_quarantine(bundle)
    return bundle


def _make_traversable(root):
    """Give every directory under root the 0755 a published bundle needs.

    A single chmod on the bundle root is not enough: the inner directories come
    from os.makedirs under the caller's umask (0077 in a root shell, so 0700),
    and on the install path copytree preserves whatever modes the source had.
    Finder and the desktop user have to traverse Contents/MacOS to reach the
    executable, so an owner-only inner directory makes an app that reports
    success and then will not open. Files keep their own modes; only the
    directory bits are normalised here, and the executable is set explicitly
    where it is copied."""
    os.chmod(root, 0o755)
    for parent, dirnames, _ in os.walk(root):
        for name in dirnames:
            os.chmod(os.path.join(parent, name), 0o755)


def _warn_quarantine(bundle):
    # A quarantined source (a binary downloaded rather than built here) makes
    # Gatekeeper prompt on every launch, which is the friction this bundle
    # exists to remove. Clearing it silently would defeat Gatekeeper for
    # exactly the binaries that should be checked, so report it instead.
    if not _have("xattr"):
        return
    proc = subprocess.run(
        ["xattr", "-p", "com.apple.quarantine",
         os.path.join(bundle, "Contents", "MacOS", APP_NAME)],
        check=False, capture_output=True, text=True)
    if proc.returncode == 0:
        sys.stderr.write(
            f"warning: the wrapped binary carries com.apple.quarantine, so "
            f"Gatekeeper will prompt on first launch; if you built it "
            f"yourself: xattr -dr com.apple.quarantine {bundle}\n")


def install(bundle, dest_root="/Applications"):
    """Copy the bundle into dest_root (default /Applications), replacing
    any older copy. dest_root is a parameter so tests can target a temp
    dir instead of the real /Applications."""
    if not os.path.isabs(dest_root):
        # A relative dest_root resolves against the cwd, so the rmtree and the
        # install would land wherever the tool happened to be run from.
        raise BundleError(
            f"install destination must be an absolute path: {dest_root!r}")
    if not os.path.isdir(dest_root):
        raise BundleError(f"install destination is not a directory: {dest_root}")
    if not os.path.isdir(bundle):
        raise BundleError(f"bundle not found: {bundle}")
    dest_root = os.path.abspath(dest_root)
    bundle = os.path.abspath(bundle)
    dest = os.path.join(dest_root, APP_NAME + ".app")
    if os.path.realpath(bundle) == os.path.realpath(dest):
        raise BundleError(f"the bundle is already at the install target: {dest}")
    _sweep_stale(dest_root, dest)
    # Copy the whole bundle out first: only once the new one is complete on
    # disk does anything touch the copy that is currently working.
    # The pid suffix is what keeps two concurrent installs from publishing
    # each other's bytes: with a fixed name, install A can pause after copying
    # and then rename whatever B left at that same path, reporting success for
    # a bundle it never copied. Each run renames only its own staging copy.
    staged = os.path.join(dest_root,
                          _scratch_name("new"))
    # lexists, not exists: a dangling symlink answers "no" to exists() and then
    # breaks copytree, and a symlink to a directory answers "yes" and then makes
    # rmtree refuse with a message about symbolic links. Either way the entry is
    # not ours to keep, and unlinking the link never touches what it points at.
    if os.path.islink(staged):
        os.unlink(staged)
    elif os.path.lexists(staged):
        shutil.rmtree(staged)
    try:
        shutil.copytree(bundle, staged, symlinks=True)
        # copytree preserves the source's modes, so a bundle that was never
        # published through build_bundle (an older copy, or one unpacked from
        # an archive with a restrictive umask) would install owner-only.
        _make_traversable(staged)
        _swap_in(staged, dest)
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    # Register so LaunchServices/Launchpad see the icon without a reboot.
    lsreg = ("/System/Library/Frameworks/CoreServices.framework/Versions/A/"
             "Frameworks/LaunchServices.framework/Versions/A/Support/"
             "lsregister")
    if os.path.isfile(lsreg):
        # Best-effort: registration only refreshes the icon cache sooner.
        subprocess.run([lsreg, "-f", dest], check=False, capture_output=True)
    return dest


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--binary", required=True,
                    help="cv4pve-vdi single-file executable to wrap")
    ap.add_argument("--icon", default=None,
                    help="icon source: .svg, .png, or prebuilt .icns")
    ap.add_argument("--out", default=None,
                    help="output directory (default: beside the binary)")
    ap.add_argument("--version", default=DEFAULT_VERSION,
                    help="version recorded for Finder display")
    ap.add_argument("--install", action="store_true",
                    help="copy the finished bundle to /Applications")
    args = ap.parse_args(argv)

    out = args.out or os.path.dirname(os.path.abspath(args.binary))
    try:
        bundle = build_bundle(args.binary, out, args.icon, args.version)
        dest = install(bundle) if args.install else bundle
    except (BundleError, OSError) as exc:
        # A read-only /Applications or a bad icon is a one-line diagnostic,
        # not a traceback. OSError covers the filesystem and subprocess
        # failures the toolchain raises outside BundleError. The text is
        # flattened here because a toolchain's stderr embedded in the message
        # is multi-line, and every failure in this tool is one line that
        # begins "error:".
        sys.stderr.write("error: " + " ".join(str(exc).split()) + "\n")
        return 2
    except KeyboardInterrupt:
        # One line rather than a stack. The message deliberately claims no
        # outcome: whether a previous bundle is still at the target depends on
        # where the interrupt landed, and main() cannot see that. What the code
        # does guarantee is that the target is never a partially built bundle.
        # _swap_in rolls the previous bundle back if the interrupt lands
        # between its two renames, and a kill that Python cannot intercept
        # leaves the moved-aside copy for the next run's sweep to restore.
        sys.stderr.write("error: interrupted\n")
        return 130
    print(dest)
    return 0


if __name__ == "__main__":
    sys.exit(main())
