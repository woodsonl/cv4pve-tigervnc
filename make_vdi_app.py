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
import stat
import struct
import subprocess
import sys
import tempfile
import time
from xml.parsers.expat import ExpatError

APP_NAME = "cv4pve-vdi"
BUNDLE_ID = "se.corsinvest.cv4pve-vdi"
# Where --install puts the bundle. Named so main() can tell that --out already
# pointed here, rather than hardcoding the path in two places.
INSTALL_ROOT = "/Applications"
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
    """Reject a version macOS will not read back as a version.

    Two separate reasons, both of which would otherwise reach the plist.
    plistlib's XML writer raises ValueError on a character outside the
    document's legal range, and main() catches only BundleError and OSError, so
    such a --version would print a traceback instead of the tool's one error:
    line. Separately, LaunchServices reads CFBundleVersion and
    CFBundleShortVersionString as up to three period-separated integers, so a
    value like "1.8.0-beta" or "v1.8.0" is written happily and then simply
    misread in Get Info, with nothing to indicate the flag was wrong. Checking
    inside plist_dict keeps the contract for library callers as well as the CLI,
    and it runs before the bundle is signed or published, so a bad version never
    leaves a half-built bundle in place.
    """
    parts = version.split(".") if version else []
    if not parts or not all(
            p.isascii() and p.isdigit() for p in parts) or len(parts) > 3:
        raise BundleError(
            "--version must be one to three dot-separated integers, for "
            f"example 1.8.0: {version!r}")
    return version


def _release_version(version):
    """The value for CFBundleShortVersionString.

    Apple defines that key as three period-separated integers, so an accepted
    short form like `1` or `1.8` is padded out rather than written as-is and
    then misread. CFBundleVersion has no such limit and keeps the input."""
    parts = version.split(".")
    parts += ["0"] * (3 - len(parts))
    return ".".join(parts)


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
        "CFBundleShortVersionString": _release_version(version),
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

# ps reports elapsed time in whole seconds, so a live owner that wrote its entry
# in the same second it started could look marginally younger than the entry.
# The slack absorbs that; it is far shorter than the interval over which a pid
# is actually recycled.
_PID_REUSE_SLACK_S = 2.0

# The three kinds of scratch entry, each tagged with the pid of the run that
# made it so a sweep can tell its own in-flight work from another's.
_SCRATCH_KINDS = ("new", "old", "stage")


def _owner_pid(entry):
    """The pid tagged into one of this tool's scratch names, else None.

    The name must carry the mark, a known kind, and ASCII digits in the range a
    macOS pid can take, and for `new` and `old` the pid must be the end of the
    name. Each part earns its place. The mark excludes a person's own dated or
    numbered copies (cv4pve-vdi.app.old.20261130, or the very plausible
    cv4pve-vdi.app.old.1 for "first backup"). The range check is what keeps the
    CLI's error contract: str.isdigit() is True for non-ASCII digits like a
    superscript two, so an unguarded int() raises ValueError, and a tag above
    the pid ceiling makes os.kill raise OverflowError. Neither is a BundleError
    or OSError, so either would escape main() as a traceback. The suffix rule
    runs both ways: `old` and `new` must end at the pid, so
    cv4pve-vdi.app.swap.old.4242.saved, a name this tool never writes, is not
    claimed and deleted; `stage` must carry a suffix, because the only stage
    this tool makes is a tempfile directory whose name is the pid plus
    tempfile's own tail. A bare cv4pve-vdi.app.swap.stage.4242 is therefore not
    ours either, and the sweep leaves it alone."""
    rest = entry[len(_SCRATCH_PREFIX):] if entry.startswith(
        _SCRATCH_PREFIX) else None
    if rest is None or not rest.startswith(_SCRATCH_MARK):
        return None
    rest = rest[len(_SCRATCH_MARK):]
    for kind in _SCRATCH_KINDS:
        if not rest.startswith(kind + "."):
            continue
        tail = rest[len(kind) + 1:]
        tag, _, suffix = tail.partition(".")
        if kind != "stage" and suffix:
            return None
        if kind == "stage" and not suffix:
            return None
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


def _process_age_seconds(pid):
    """How long a pid has been running, or None if it cannot be determined.

    Used to tell a live owner from a recycled pid: the OS hands out a pid again
    after its first user exits, so a live pid is not by itself proof that the
    run which wrote a scratch name is still there."""
    try:
        proc = subprocess.run(["ps", "-o", "etime=", "-p", str(pid)],
                              check=False, capture_output=True, text=True)
    except OSError:
        return None
    if proc.returncode != 0:
        return None
    return _parse_etime(proc.stdout.strip())


def _parse_etime(text):
    """Parse ps's elapsed-time field ([[DD-]hh:]mm:ss) into seconds.

    The day form is always DD-hh:mm:ss, so a day prefix requires three
    remaining parts; accepting the two-part form would read a malformed field as
    a plausible age, and this value decides whether a live run's backup is
    deleted."""
    if not text:
        return None
    days = 0
    has_days = False
    if "-" in text:
        d, text = text.split("-", 1)
        if not d.isdigit() or not 1 <= len(d) <= 3:
            return None
        days = int(d)
        has_days = True
    parts = text.split(":")
    if not all(p.isdigit() for p in parts):
        return None
    if not (3 if has_days else 2) <= len(parts) <= 3:
        return None
    # ps zero-pads every field but the leading hours, so a short trailing field
    # means the text is not an elapsed-time field at all.
    if any(len(p) != 2 for p in parts[1:]) or not 1 <= len(parts[0]) <= 2:
        return None
    seconds = 0
    for part in parts:
        seconds = seconds * 60 + int(part)
    return days * 86400 + seconds


def _entry_is_owned_by_live_run(entry, st):
    """Whether a scratch entry belongs to a run of this tool that is still
    alive, i.e. the entry is in flight and must be left alone.

    A live pid alone is not enough. If the process with that pid started after
    the entry was created, the pid was recycled and the entry is an orphan, so
    the sweep is free to reclaim or restore it. That distinction is what lets a
    rewrap recover an executable sitting in an orphaned backup instead of
    failing "binary not found" forever while some unrelated process happens to
    hold the number.

    st is the caller's lstat of the entry, passed in so the decision and the
    caller's own use of the entry rest on one lookup. The creation time is
    st_ctime, not st_mtime: install() stages its copy with copytree, which
    copies the source bundle's mtime onto the stage, so a stage built from a
    day-old bundle would look a day older than the run that made it and the
    sweep would delete a live install's staging directory out from under it.
    ctime is set when the entry appears in the directory and copytree cannot
    write it, which makes it the only timestamp here that means "this run
    created this".

    Returns a bool. Callers evaluate it once per entry per sweep and reuse the
    answer: asking twice lets the owner die in between, which would leave a
    backup neither restored (the selection pass saw it as live) nor spared (the
    delete pass saw it as dead)."""
    owner = _owner_pid(entry)
    if owner is None or owner == os.getpid():
        return False
    if not _pid_alive(owner):
        return False
    born = st.st_ctime
    # ps reports the age as of the moment it samples, so bracket the call: the
    # owner's start time is only known to lie within
    # [t_before - age, t_after - age]. Deriving the entry's age at some later
    # instant would let a pause between the sample and the comparison inflate
    # the difference and make a live owner look recycled.
    t_before = time.time()
    age = _process_age_seconds(owner)
    if age is None:
        # Cannot tell; spare it. Leaving litter behind is the safe error.
        return True
    # A live owner started before it created this entry, so it is always at
    # least as old as the entry. Call the pid recycled only when even the
    # *oldest* reading of the owner's start time postdates the entry by more
    # than the slack that absorbs ps's one-second granularity. Ambiguity goes
    # to "live", because the failure this guards is deleting a running install's
    # only copy of the previous app.
    return (t_before - age) - born <= _PID_REUSE_SLACK_S


def _remove_scratch(path):
    """Delete a scratch entry whichever of the three kinds it is.

    shutil.rmtree refuses a symlink outright, and a symlink left at a backup
    name poisons every later sweep: it can never be removed, and once its
    target moves it becomes a dangling link that os.stat raises on. Unlinking
    the link never touches whatever it pointed at. A plain file is the third
    kind a scratch name can hold -- a swap that moved a non-directory dest
    aside puts one there -- and rmtree's ignore_errors swallows its failure
    silently, leaving an entry every later sweep walks past and that a future
    rename onto the same name then fails on."""
    if os.path.islink(path):
        os.unlink(path)
    elif os.path.isdir(path):
        shutil.rmtree(path, ignore_errors=True)
    elif os.path.lexists(path):
        os.unlink(path)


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

    Only names whose owner is gone are touched. Liveness is decided once per
    entry and reused by both passes below: deciding it twice lets the owner die
    in between, which would leave a backup neither restored (the selection pass
    saw a live owner) nor spared (the delete pass saw a dead one).
    """
    try:
        entries = os.listdir(parent)
    except OSError:
        return
    live = {}
    backups = []
    for entry in entries:
        path = os.path.join(parent, entry)
        try:
            st = os.lstat(path)
        except OSError:
            continue
        owned = _entry_is_owned_by_live_run(entry, st)
        live[entry] = owned
        if owned or not _is_backup_name(entry):
            continue
        # The lstat is a second lookup after listdir, so the entry can vanish or
        # be a dangling symlink by the time it is used. Such a candidate is
        # simply not a restore source; ordering the rest by creation time still
        # works, and ctime is the one that says when the entry actually appeared
        # (a moved-aside backup keeps whatever mtime its bundle carried).
        backups.append((st.st_ctime, entry))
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
        if live.get(entry, False):
            continue
        _remove_scratch(os.path.join(parent, entry))


def _swap_in(staged, dest):
    """Rename staged onto dest, keeping the previous dest recoverable.

    The old copy is moved aside rather than deleted, so a failure partway
    through (a rename that cannot complete, Ctrl-C) rolls back to the bundle
    that was already working instead of leaving nothing at dest.
    """
    backup = None
    try:
        if os.path.islink(dest) and not os.path.exists(dest):
            # A dangling link at the target is not a bundle, but it is also an
            # entry os.rename cannot replace (ENOTDIR) while exists() answers
            # "absent", so the move-aside is skipped and the commit rename then
            # fails the same way on every future run: the target is blocked
            # forever and nothing in the tool ever clears it, because the sweep
            # only touches scratch names. The link points at nothing, so
            # removing it destroys nothing.
            os.unlink(dest)
        if os.path.exists(dest):
            backup = os.path.join(os.path.dirname(dest),
                                  _scratch_name("old"))
            # _remove_scratch, not rmtree: a symlink at the backup name is a
            # kind rmtree refuses, and the refusal used to be swallowed, which
            # left the link in place for the rename below to fail on.
            with contextlib.suppress(OSError):
                _remove_scratch(backup)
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
            try:
                os.rename(backup, dest)
            except OSError as rollback_exc:
                # The original failure propagates and main() prints the one
                # error: line, so this goes out as a warning: without it the
                # operator sees only the commit error and never learns that the
                # previous app is still on disk, nor under which name to find it.
                sys.stderr.write(
                    "warning: could not put the previous bundle back; it is "
                    "still at " + backup + " ("
                    + " ".join(str(rollback_exc).split()) + ")\n")
        raise
    if backup is not None:
        _remove_scratch(backup)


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


def _icns_table(path):
    """Return (image entry count, whether the table tiles the file exactly).

    Walks the table the way iconutil writes it: an 8-byte container header
    followed by 8-byte (fourcc, length) entries. The 'info' entry is metadata
    rather than an image and is not counted. This deliberately does not validate
    the fourccs; the realistic bad inputs are a wrong format, a truncated file,
    and a container with no entries, and all three are caught by the count and
    the tiling result. A file with sound framing and invented fourccs is not
    something this tool's inputs produce, since an .icns here is either the
    user's own or iconutil's output.

    The tiling result matters on its own. A container can declare a correct
    total length in its header and then carry an entry whose own length runs
    past the end of the file; stopping at that entry would report the images
    seen so far and let a half-written icon into the bundle."""
    with open(path, "rb") as fh:
        data = fh.read()
    count = 0
    offset = 8
    while offset + 8 <= len(data):
        fourcc = data[offset:offset + 4].decode("latin1")
        length = struct.unpack(">I", data[offset + 4:offset + 8])[0]
        if length < 8 or offset + length > len(data):
            return count, False
        if fourcc != "info":
            count += 1
        offset += length
    return count, offset == len(data)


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
    count, tiles = _icns_table(path)
    if not tiles:
        raise BundleError(
            f"ICNS entry table does not match the file size: {path}")
    if not count:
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
    """Normalise what a published bundle may carry on disk.

    Every real directory gets 0755. A single chmod on the bundle root is not
    enough: the inner directories come from os.makedirs under the caller's
    umask (0077 in a root shell, so 0700), and on the install path copytree
    preserves whatever modes the source had. Finder and the desktop user have
    to traverse Contents/MacOS to reach the executable, so an owner-only inner
    directory makes an app that reports success and then will not open.

    Every regular file loses its setuid, setgid and group/other write bits.
    build_bundle already refuses to reproduce a setuid source into the bundle
    it copies, and --install normally runs as root, so a source carrying a
    4755 executable or a 666 resource would otherwise be published into
    /Applications with those bits intact: a root-placed setuid binary, or a
    file every local user can rewrite inside an app they all execute. A
    published app needs none of those bits on any file.

    Symlinks are never followed. install() copies them with symlinks=True, so a
    bundle can carry a link to a directory outside itself, and chmod follows
    links: a root-run install would otherwise widen the permissions on someone's
    private directory somewhere else on the disk, and it would do so even when
    the install later fails and the bundle is rolled back. A symlinked file is
    likewise left alone: its own link bits carry no mode, and chmodding through
    it would rewrite a file outside the bundle."""
    os.chmod(root, 0o755)
    stack = [root]
    while stack:
        parent = stack.pop()
        try:
            names = os.listdir(parent)
        except OSError:
            continue
        for name in names:
            path = os.path.join(parent, name)
            try:
                # lstat, not stat: it reports the link itself, so a symlink to a
                # directory is neither chmodded nor descended into.
                st = os.lstat(path)
            except OSError:
                continue
            if stat.S_ISDIR(st.st_mode):
                os.chmod(path, 0o755)
                stack.append(path)
            elif stat.S_ISREG(st.st_mode) and (
                    st.st_mode & (stat.S_ISUID | stat.S_ISGID
                                  | stat.S_IWGRP | stat.S_IWOTH)):
                try:
                    os.chmod(path, st.st_mode
                             & ~(stat.S_ISUID | stat.S_ISGID
                                 | stat.S_IWGRP | stat.S_IWOTH))
                except OSError:
                    continue


def _normalize_executable(bundle):
    """Give the bundle's main executable the 0755 a published app needs.

    _make_traversable widens directories and strips dangerous bits, but it
    never adds read or execute to a file, so a source whose main executable is
    owner-only (an older copy, or one unpacked under a restrictive umask)
    installs owner-only and cannot be run by the desktop user who launches it,
    even though the install reported success. The name comes from the plist
    rather than APP_NAME, so a hand-assembled bundle whose executable is named
    differently is still fixed. Best-effort on the chmod: if the file is gone
    or unchmoddable, _require_bundle_layout (which install() runs on the staged
    copy right after this) is the one that reports it."""
    plist = os.path.join(bundle, "Contents", "Info.plist")
    try:
        with open(plist, "rb") as fh:
            info = plistlib.load(fh)
    except (OSError, ValueError, ExpatError):
        return
    exe_name = info.get("CFBundleExecutable") if isinstance(info, dict) else None
    if not isinstance(exe_name, str) or not exe_name \
            or os.path.basename(exe_name) != exe_name:
        return
    exe = os.path.join(bundle, "Contents", "MacOS", exe_name)
    try:
        # lstat, not stat: if the executable is a symlink, chmod would follow it
        # and rewrite the mode of a file outside the bundle. _require_bundle_layout
        # rejects an executable resolving outside the bundle, but it runs after
        # this, so the link has to be left alone here rather than chmodded
        # through and reported only afterwards.
        st = os.lstat(exe)
    except OSError:
        return
    if stat.S_ISLNK(st.st_mode):
        return
    # Compare permission bits only: st_mode carries the file-type bits too, so
    # a permission value could never equal it and the guard would chmod always.
    mode = stat.S_IMODE(st.st_mode)
    # Widen the read/execute bits a published app needs, and drop any setuid,
    # setgid or sticky bit a source carried: build_bundle refuses to reproduce
    # those into a bundle it copies, and --install runs as root, so a 4755
    # source executable must not reach /Applications with the bit intact.
    # Nothing is narrowed, so an intentionally 0775 file stays 0775 and a
    # 0700 one comes up 0755, the mode build_bundle gives the executable.
    target = (mode | stat.S_IRGRP | stat.S_IXGRP
              | stat.S_IROTH | stat.S_IXOTH) \
        & ~(stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX)
    if target != mode:
        with contextlib.suppress(OSError):
            os.chmod(exe, target)


def _warn_quarantine(bundle):
    # A quarantined source (a binary downloaded rather than built here) makes
    # Gatekeeper prompt on every launch, which is the friction this bundle
    # exists to remove. Clearing it silently would defeat Gatekeeper for
    # exactly the binaries that should be checked, so report it instead.
    if not _have("xattr"):
        return
    # This runs after the bundle has already replaced the previous one, so a
    # failure here must not reach main() as an error: an unreadable quarantine
    # attribute is a lost warning, not a lost build. check=False only covers a
    # process that starts and exits nonzero; a failure to start raises OSError.
    try:
        proc = subprocess.run(
            ["xattr", "-p", "com.apple.quarantine",
             os.path.join(bundle, "Contents", "MacOS", APP_NAME)],
            check=False, capture_output=True, text=True)
    except OSError as exc:
        sys.stderr.write("warning: could not check for quarantine: "
                         + " ".join(str(exc).split()) + "\n")
        return
    if proc.returncode == 0:
        sys.stderr.write(
            f"warning: the wrapped binary carries com.apple.quarantine, so "
            f"Gatekeeper will prompt on first launch; if you built it "
            f"yourself: xattr -dr com.apple.quarantine {bundle}\n")


def _require_bundle_layout(bundle):
    """Refuse a directory that is not a usable .app bundle.

    install() replaces the working app with whatever it is given, so an empty
    directory or a half-copied bundle would be published and reported as
    success, leaving the user with an app that has no Info.plist and nothing to
    execute. The check is the minimum that makes the thing launchable: a plist
    that parses to a mapping, and the executable it names present, runnable, and
    actually part of the bundle. It is deliberately not a check that this tool
    built the bundle, so an older build or a hand-assembled one still installs.
    """
    plist = os.path.join(bundle, "Contents", "Info.plist")
    # plistlib raises InvalidFileException (a ValueError) for bytes that are not
    # a plist at all and ExpatError (not a ValueError) for truncated XML, so both
    # names are needed; neither is caught by main()'s OSError clause.
    try:
        with open(plist, "rb") as fh:
            info = plistlib.load(fh)
    except OSError as exc:
        raise BundleError(f"source bundle has no readable Info.plist "
                          f"({exc}): {bundle}")
    except (ValueError, ExpatError) as exc:
        raise BundleError(f"source bundle has an unreadable Info.plist "
                          f"({exc}): {bundle}")
    if not isinstance(info, dict):
        # A plist holding an array or a scalar is valid plist data and loads
        # fine, and info.get() would then raise AttributeError, which is neither
        # a BundleError nor an OSError and so would escape main() as a traceback.
        raise BundleError(
            f"source bundle's Info.plist is not a dictionary "
            f"({type(info).__name__}): {plist}")
    exe_name = info.get("CFBundleExecutable")
    if not isinstance(exe_name, str) or not exe_name:
        raise BundleError(
            f"source bundle's Info.plist names no CFBundleExecutable: {plist}")
    if os.path.basename(exe_name) != exe_name:
        # os.path.join throws away Contents/MacOS when the name is absolute, and
        # a name with separators can point outside the bundle, so the validator
        # would be checking a file the bundle does not contain.
        raise BundleError(
            "source bundle's CFBundleExecutable must be a bare filename, not "
            f"{exe_name!r}: {plist}")
    exe = os.path.join(bundle, "Contents", "MacOS", exe_name)
    if not os.path.isfile(exe):
        raise BundleError(f"source bundle is missing its executable: {exe}")
    # A symlink is allowed (some bundles link the launcher), but it has to land
    # inside the bundle: copytree copies links as links, so one pointing
    # elsewhere would leave the published app depending on a path that install
    # never copied.
    real_exe = os.path.realpath(exe)
    real_bundle = os.path.realpath(bundle)
    if not (real_exe == real_bundle
            or real_exe.startswith(real_bundle + os.sep)):
        raise BundleError(
            f"source bundle's executable resolves outside the bundle: {exe} -> "
            f"{real_exe}")
    if not os.access(exe, os.X_OK):
        raise BundleError(f"source bundle's executable is not runnable: {exe}")


def _source_fingerprint(root):
    """What the source bundle contained, enough to notice it changed underneath
    a copy in progress.

    install() lists the tree and then copies file by file, so a rebuild that
    publishes into the same path mid-copy leaves the staged bundle mixed: the
    executable from one build and the plist from another, with version keys that
    no longer describe the binary. build_bundle always publishes by rename, so a
    replacement changes the directory's own inode, and any edit changes a file's
    size or mtime. Neither is visible to a check that runs only before the copy,
    which is why install() takes this twice and compares.

    Returns None if anything vanished mid-walk, which is itself a change.
    Symlinked directories are not descended into, matching copytree's
    symlinks=True and _make_traversable."""
    seen = []
    try:
        root_st = os.lstat(root)
    except OSError:
        return None
    seen.append((".", stat.S_IFMT(root_st.st_mode), root_st.st_dev,
                 root_st.st_ino, root_st.st_size, root_st.st_mtime_ns))
    for parent, dirnames, filenames in os.walk(root):
        dirnames.sort()
        for name in sorted(dirnames) + sorted(filenames):
            path = os.path.join(parent, name)
            try:
                st = os.lstat(path)
            except OSError:
                return None
            seen.append((os.path.relpath(path, root), stat.S_IFMT(st.st_mode),
                         st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns))
    return tuple(sorted(seen))


def install(bundle, dest_root=None):
    """Copy the bundle into dest_root (default INSTALL_ROOT), replacing
    any older copy. dest_root is a parameter so tests can target a temp
    dir instead of the real /Applications.

    The default is resolved inside the body rather than in the signature: a
    default expression is evaluated once at def time, so a caller that rebinds
    INSTALL_ROOT would still get the path baked in when the module was
    imported, and a test that patched the constant would silently write to the
    real /Applications while believing it was sandboxed."""
    if dest_root is None:
        dest_root = INSTALL_ROOT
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
    common = os.path.commonpath([bundle, dest_root])
    if common == bundle:
        # Staging inside the source makes copytree walk into its own output and
        # copy the copy until the disk fills. The check above only covers the
        # exact self-install; this covers any destination inside the bundle.
        raise BundleError(
            f"install destination is inside the source bundle: {dest_root}")
    _require_bundle_layout(bundle)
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
        before = _source_fingerprint(bundle)
        shutil.copytree(bundle, staged, symlinks=True)
        after = _source_fingerprint(bundle)
        if before is None or after is None or before != after:
            # None is itself the "changed underneath us" answer (something
            # vanished mid-walk), and two walks that both vanish can return the
            # same None, so the sentinel has to be refused by name: a plain
            # inequality would call two failed walks equal and publish exactly
            # the mixed-generation bundle the comparison exists to catch. The
            # staged copy is a mix of two source generations, so the plist may
            # not describe the executable beside it. Refusing is the only
            # honest option: the mixed bytes are already copied and there is no
            # way to tell which file came from which build.
            raise BundleError(
                "the source bundle changed while it was being copied; "
                "re-run the install once the build has finished: "
                + bundle)
        # copytree preserves the source's modes, so a bundle that was never
        # published through build_bundle (an older copy, or one unpacked from
        # an archive with a restrictive umask) would install owner-only.
        # _make_traversable also strips setuid/setgid/other-writable from every
        # file, which is the point on this path: --install normally runs as
        # root, so a source carrying a 4755 binary would otherwise be published
        # into /Applications with the bit intact.
        _make_traversable(staged)
        # _make_traversable widens directories and strips dangerous bits but
        # never adds read or execute to a file. A source whose main executable
        # is 0700 passes the source-side runnable check when root runs the
        # install (root can always execute it), copytree preserves the 0700, and
        # the published app would then be unrunnable by the desktop user who
        # actually launches it. Normalise the staged executable to the same 0755
        # build_bundle gives it.
        _normalize_executable(staged)
        # Validate the copy that is about to replace the installed app, not just
        # the source we checked before copying. If the executable was removed
        # from the source after that early check, both fingerprints describe the
        # same incomplete tree and the comparison passes; re-checking the staged
        # copy is what keeps a bundle with no executable from being published.
        _require_bundle_layout(staged)
        _swap_in(staged, dest)
    except BaseException:
        shutil.rmtree(staged, ignore_errors=True)
        raise
    _register(dest)
    return dest


def _register(bundle):
    """Tell LaunchServices about a freshly placed bundle so Launchpad and
    Finder pick up its icon without waiting for the daily scan.

    Best-effort in every way. It runs after the swap has committed, so nothing
    here may raise: check=False covers a process that starts and exits nonzero,
    and a failure to start raises OSError, which would otherwise report exit 2
    for an install that already succeeded."""
    lsreg = ("/System/Library/Frameworks/CoreServices.framework/Versions/A/"
             "Frameworks/LaunchServices.framework/Versions/A/Support/"
             "lsregister")
    if not os.path.isfile(lsreg):
        return
    try:
        subprocess.run([lsreg, "-f", bundle], check=False,
                       capture_output=True)
    except OSError as exc:
        sys.stderr.write("warning: could not register the app: "
                         + " ".join(str(exc).split()) + "\n")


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
        if not args.install:
            dest = bundle
        elif os.path.realpath(bundle) == os.path.realpath(
                os.path.join(INSTALL_ROOT, APP_NAME + ".app")):
            # --out was already the install root, so the build published the app
            # where it belongs. install() refuses to copy a bundle onto itself,
            # and it should: as a library call that is a caller error. Here the
            # work is genuinely done, and reporting exit 2 would contradict the
            # app that is now in place, so just register it.
            dest = bundle
            _register(dest)
        else:
            dest = install(bundle)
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
