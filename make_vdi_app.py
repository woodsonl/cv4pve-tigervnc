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
import fcntl
import hashlib
import json
import os
import plistlib
import re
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
_VERSION_RE = re.compile(r"^[0-9]+(\.[0-9]+){0,2}$")


def _default_version():
    """The release the lock names, falling back to the repo's VERSION.

    Both files are optional context for a copied-around script, so a missing
    or unreadable one is not an import error. A lock tag macOS could not read
    back is ignored rather than handed to the plist, which would fail later
    with a message about a flag the caller never passed.
    """
    here = os.path.dirname(os.path.abspath(__file__))
    try:
        with open(os.path.join(here, "upstream.lock.json"),
                  encoding="utf-8") as fh:
            parsed = json.load(fh)
    except (OSError, ValueError):
        parsed = None
    tag = parsed.get("tag") if isinstance(parsed, dict) else None
    if isinstance(tag, str) and _VERSION_RE.fullmatch(tag):
        return tag
    try:
        with open(os.path.join(here, "VERSION"), encoding="utf-8") as fh:
            version = fh.read().strip()
    except (OSError, ValueError):
        return "0.0.0"
    return version if _VERSION_RE.fullmatch(version) else "0.0.0"


# Kept for the CLI default and callers that want the resolved value; the
# builder takes it as an argument so a sync that rewrites the lock is not
# masked by a value frozen at import.
DEFAULT_VERSION = _default_version()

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
    if not isinstance(version, str) or not _VERSION_RE.fullmatch(version):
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


def _clear_dangling_dest(dest):
    """Remove a symlink at the install target that points at nothing.

    Such an entry is the one shape that exists() calls "absent" and os.rename()
    refuses to replace (ENOTDIR). Left in place it is a permanent dead end: the
    swap skips its move-aside because nothing seems to be there, the commit
    rename fails, and the sweep never touches the target because it is not a
    scratch name, so every later build and install fails the same way. The link
    resolves to nothing, so removing it destroys nothing."""
    if os.path.islink(dest) and not os.path.exists(dest):
        os.unlink(dest)


def _is_restorable_bundle(path):
    """Whether a scratch entry is a bundle this run may put back at dest.

    The restore renames the newest accepted candidate onto the install target
    and deletes every other one, so whatever is accepted becomes what every
    user of this machine launches, and the genuine last-known-good bundle is
    gone. That is a promotion, and it needs the checks a promotion needs.

    A name-only test is not enough. The scratch names are predictable and the
    destination is normally /Applications, which on macOS is group-writable
    without a sticky bit: any member of the admin group may create an entry
    there, including one at a backup name, and may choose the pid tag so that
    no live process owns it. Without these checks such an entry would be
    renamed onto the launch path while the real bundle was deleted beside it.

    So: the entry and each component the check reads must be real, not links
    (os.path.isdir and isfile both follow them, so a single planted link makes
    any directory pass as a bundle); and the entry must be owned by root or by
    this process, because a bundle this tool staged cannot be owned by anyone
    else. Ownership is the check that cannot be talked around by picking a
    cleverer path shape.
    """
    try:
        st = os.lstat(path)
    except OSError:
        return False
    if not stat.S_ISDIR(st.st_mode):
        return False
    if st.st_uid not in (0, os.geteuid()):
        return False
    contents = os.path.join(path, "Contents")
    try:
        cst = os.lstat(contents)
    except OSError:
        return False
    if not stat.S_ISDIR(cst.st_mode):
        return False
    try:
        pst = os.lstat(os.path.join(contents, "Info.plist"))
    except OSError:
        return False
    return stat.S_ISREG(pst.st_mode)


def _sweep_stale(parent, dest=None):
    """Clear swap-scratch left by a run that died mid-swap.

    A leftover backup is only garbage once something is installed at dest. With
    nothing at dest, the newest backup that is actually a bundle is the last
    working copy of the app, so it is renamed back rather than deleted: a run
    killed by a signal that Python cannot intercept (SIGKILL, a power loss)
    between moving the old bundle aside and renaming the new one into place
    would otherwise lose the app the user already had, because the next run
    would sweep it away.

    Only names whose owner is gone are touched, and only names this pass
    assessed are eligible for deletion at all: an entry whose lstat failed is
    left alone, because the alternative is deleting a live run's entry on the
    strength of a lookup that never answered.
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
            # Not assessed: neither its kind nor its owner is known, so neither
            # pass below may act on it. Recording it as "not live" would delete
            # a live run's entry on the strength of a failed lookup.
            live[entry] = True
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
    if dest is not None:
        # A dangling link at dest is not a bundle, but os.rename cannot replace
        # it, so leaving it would strand every backup behind a rename that can
        # never succeed on every future run. Clearing it first is what makes the
        # exists() test below safe: after a successful clear, exists() and
        # lexists() agree.
        with contextlib.suppress(OSError):
            _clear_dangling_dest(dest)
    # exists(), not lexists(), deliberately. The only entry where they differ is
    # a dangling link, and the pass above just tried to remove it. If that removal
    # failed (an immutable link, a directory this run cannot write), routing into
    # the restore branch is the better outcome: the rename fails, the sweep warns
    # and returns with every candidate intact. Skipping straight past it would
    # fall through to the delete pass and destroy the backups behind a link that
    # blocks the target anyway.
    if dest is not None and backups and not os.path.exists(dest):
        # Newest first, but only a candidate that is a bundle may become dest.
        # Renaming a plain file there would report a restored app, delete the
        # real backup beside it, and leave the user with a file where their app
        # was.
        for _, newest in backups:
            if not _is_restorable_bundle(os.path.join(parent, newest)):
                continue
            try:
                os.rename(os.path.join(parent, newest), dest)
            except OSError as exc:
                # The restore is the whole point of this branch. Saying it
                # worked and then deleting the remaining backups would leave the
                # user with nothing at all, so report the failure and leave every
                # candidate intact for the next run or a manual rename.
                sys.stderr.write(
                    "warning: a previous build or install was interrupted "
                    f"mid-swap and the last bundle could not be restored "
                    f"({exc}); {len(backups)} candidate(s) left under scratch "
                    f"names in {parent}\n")
                return
            sys.stderr.write(
                "warning: a previous build or install was interrupted "
                "mid-swap; the last complete bundle was restored before "
                "continuing\n")
            keep.add(newest)
            break
    for entry in entries:
        if entry in keep or not _is_scratch_name(entry):
            continue
        # Every entry in the listing is in `live` by now: the pass above records
        # one either way, and an entry whose lstat failed is recorded as live
        # precisely so this line cannot mistake "unknown" for "owner is gone".
        if live[entry]:
            continue
        _remove_scratch(os.path.join(parent, entry))


def _swap_in(staged, dest, before_swap=None):
    """Rename staged onto dest, keeping the previous dest recoverable.

    The old copy is moved aside rather than deleted, so a failure partway
    through (a rename that cannot complete, Ctrl-C) rolls back to the bundle
    that was already working instead of leaving nothing at dest.
    """
    backup = None
    try:
        # Last-moment caller guard (install.sh passes one that refuses while
        # the app is running). It runs before anything moves, so a refusal
        # here leaves dest exactly as it was.
        if before_swap is not None:
            before_swap()
        _clear_dangling_dest(dest)
        if os.path.islink(dest):
            # A link that resolves to something is a decision someone made:
            # pointing the installed name at a build directory is how people
            # develop against an app. Moving it aside and deleting it on success
            # destroys that artifact, and the sweep will not give it back because
            # it was renamed to a scratch name and then removed as garbage.
            # Following the link instead would write outside the destination
            # this run was asked to touch. Both are worse than stopping.
            raise BundleError(
                f"the install target is a symlink to "
                f"{os.path.realpath(dest)!r}; remove it if you want this tool "
                f"to manage the bundle at {dest}")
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


def build_bundle(binary, out_dir, icon_src=None, version=None):
    """Create <out_dir>/cv4pve-vdi.app around the given binary.

    Returns the bundle path. An existing bundle at that path is replaced.
    The version is resolved at call time, not bound as a def-time default, so
    a lock rewritten by a sync is visible to the next build.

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
    if version is None:
        version = _default_version()
    # Refuse to publish a bundle inside another bundle. --out defaults to the
    # binary's directory, and the documented rewrap points --binary at the
    # executable inside the installed app, so the default lands a second
    # cv4pve-vdi.app in Contents/MacOS. While the run is in flight that nested
    # bundle is inside the sealed resources of the app the user is running; if
    # the run then fails and rolls back, the leftover directory is still there
    # and the user's working app no longer passes codesign --verify. Nothing
    # about this tool's job needs a bundle nested in a bundle, so the shape is
    # refused rather than cleaned up afterwards.
    resolved_out = os.path.realpath(out_dir)
    candidate = resolved_out
    while True:
        if candidate.endswith(".app") and os.path.isdir(candidate):
            raise BundleError(
                "--out must not be inside an existing bundle; the finished "
                f"app would be nested inside {candidate}: {out_dir}")
        parent = os.path.dirname(candidate)
        if parent == candidate:
            break
        candidate = parent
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

        # Ad-hoc signature: Gatekeeper accepts locally built bundles for the
        # building user; a hardened-runtime Developer ID is not available here.
        # --force is required because the copied binary already carries the
        # signature from its own build. codesign only exists on macOS; skip it
        # elsewhere (the bundle is a macOS-only artifact, but the module is
        # imported by the suite on Linux).
        if _have("codesign"):
            _run(["codesign", "--force", "--sign", "-", stage])

        # TemporaryDirectory creates the stage 0700, and _swap_in renames that
        # directory into place, so without this the published bundle is
        # owner-only: Finder and the desktop user cannot traverse into
        # Contents/MacOS. A root-run --install would otherwise "succeed" while
        # leaving an app the logged-in user cannot open.
        #
        # This runs after codesign, not before. codesign writes its own
        # _CodeSignature members and they inherit the caller's umask, so
        # normalising first would leave the signature unreadable to whoever
        # launches the app. chmod is not part of what the signature seals, so
        # widening the modes afterwards leaves the bundle valid: verified with
        # codesign --verify --deep --strict against a bundle signed at umask 077
        # and then normalised.
        _make_traversable(stage)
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

    Read bits are added to one named set of files, not to the whole tree. A
    bundle built at umask 077 gets Contents/Info.plist and the _CodeSignature
    members this tool's own steps write at 0600, and the desktop user who
    launches the app cannot read them: the same "reported success, will not
    open" failure the directory half exists to prevent. Widening every file is
    not the way to fix that. A bundle is a directory someone else assembled,
    and it can carry a file its owner deliberately kept at 0600; a root-run
    install that made it world-readable in /Applications would leak it to every
    local user, silently, as a side effect of a mode pass. So the widening is
    keyed to the paths this tool knows must be readable and nothing else.

    A file whose mode cannot be normalised is fatal rather than skipped. The
    copy inherits the source's BSD file flags, and UF_IMMUTABLE makes the chmod
    fail with EPERM: skipping it would publish the setuid bit the pass exists
    to remove, silently. The flags are cleared and the chmod retried, and only
    a file that still resists stops the install.

    Symlinks are never followed. install() copies them with symlinks=True, so a
    bundle can carry a link to a directory outside itself, and chmod follows
    links: a root-run install would otherwise widen the permissions on someone's
    private directory somewhere else on the disk, and it would do so even when
    the install later fails and the bundle is rolled back. A symlinked file is
    likewise left alone: its own link bits carry no mode, and chmodding through
    it would rewrite a file outside the bundle."""
    _set_mode(root, 0o755)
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
                _set_mode(path, 0o755)
                stack.append(path)
            elif stat.S_ISREG(st.st_mode):
                mode = stat.S_IMODE(st.st_mode)
                target = mode & ~(stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX
                                  | stat.S_IWGRP | stat.S_IWOTH)
                if _must_be_readable(os.path.relpath(path, root)):
                    target |= stat.S_IRGRP | stat.S_IROTH
                if target != mode:
                    _set_mode(path, target)


# The files a published bundle has to expose to whoever launches it. Info.plist
# is what LaunchServices reads to find the bundle at all; the _CodeSignature
# members are what codesign writes for itself and the kernel maps on exec; the
# icon is what this tool writes and Finder draws. Both of the first two are
# written by this tool's own steps, so their mode is whatever the caller's umask
# allowed, which for a root shell is 0600. Nothing else in the tree is this
# tool's business: everything else came from someone else's bundle, at a mode
# they chose.
_MUST_BE_READABLE = (
    "Contents/Info.plist",
    "Contents/Resources/AppIcon.icns",
)
_MUST_BE_READABLE_DIRS = ("Contents/_CodeSignature/",)


def _must_be_readable(rel):
    """Whether a bundle-relative path must be readable by the launching user."""
    return (rel in _MUST_BE_READABLE
            or rel.startswith(_MUST_BE_READABLE_DIRS))


def _set_mode(path, mode):
    """chmod that refuses to fail quietly.

    A file copied out of a source bundle can arrive carrying the source's BSD
    flags, and copytree copies UF_IMMUTABLE along with the mode. chmod on such a
    file raises EPERM, so a caller that skipped failures would publish exactly
    the setuid bit it was written to strip and report success. Clearing the
    flags and retrying handles the case that actually happens; anything that
    still resists is a bundle this tool must not publish."""
    try:
        os.chmod(path, mode)
        return
    except OSError as exc:
        first = exc
    # Only the owner can clear UF_* flags, and the entry was just created by
    # this run, so this succeeds wherever clearing the bit is possible at all.
    # os.chflags and st_flags do not exist off macOS/BSD; there the retry is
    # skipped and the original failure is the one reported.
    flags = getattr(os.lstat(path), "st_flags", 0)
    if flags and hasattr(os, "chflags"):
        with contextlib.suppress(OSError):
            os.chflags(path, 0)
        try:
            os.chmod(path, mode)
            return
        except OSError:
            pass
    raise BundleError(f"could not set mode {oct(mode)} on the staged bundle "
                      f"({first}): {path}")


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


def _acquire_install_lock(dest_root):
    """An exclusive lock file fd for installs into dest_root.

    The lock name is keyed by the resolved destination, so installs into
    different roots do not block each other and two installs into the same
    root serialize instead of interleaving their staging copies and swaps.
    The lock directory lives in the per-user temp dir, never in dest_root:
    /Applications is group-writable, so a lock pathname there could be
    swapped under a holder. Raises BundleError when another install holds
    the lock right now.
    """
    lock_dir = os.path.join(tempfile.gettempdir(), "cv4pve-vdi-locks")
    if os.path.islink(lock_dir):
        raise BundleError(
            f"install lock directory is a symbolic link: {lock_dir}")
    os.makedirs(lock_dir, 0o700, exist_ok=True)
    # A pre-existing directory keeps its mode and owner: verify both before
    # trusting locks inside it, and tighten the mode when we own it. A
    # foreign-owned directory is a hard refusal, never a silent proceed.
    lock_stat = os.lstat(lock_dir)
    if not stat.S_ISDIR(lock_stat.st_mode) \
            or lock_stat.st_uid != os.geteuid():
        raise BundleError(
            f"install lock directory is not owned by this user: {lock_dir}")
    if lock_stat.st_mode & 0o077:
        os.chmod(lock_dir, 0o700)
        lock_stat = os.lstat(lock_dir)
        if lock_stat.st_mode & 0o077:
            raise BundleError(
                f"install lock directory is not private: {lock_dir}")
    key = hashlib.sha256(
        os.path.realpath(dest_root).encode("utf-8")).hexdigest()[:16]
    fd = os.open(os.path.join(lock_dir, key + ".lock"),
                 os.O_CREAT | os.O_RDWR, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        raise BundleError(
            f"another install into {dest_root} is already running")
    return fd


def install(bundle, dest_root=None, before_swap=None):
    """install() with the per-destination lock held for the whole swap.

    before_swap, when given, runs inside _swap_in immediately before the
    destination moves aside; raising there aborts the install with the
    installed bundle untouched.
    """
    root = INSTALL_ROOT if dest_root is None else dest_root
    lock_fd = _acquire_install_lock(root)
    try:
        return _install_impl(bundle, dest_root, before_swap)
    finally:
        os.close(lock_fd)


def _install_impl(bundle, dest_root=None, before_swap=None):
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
    # Both containment guards compare resolved paths. abspath only collapses
    # ".." and a trailing slash, so a dest_root reached through a symlink that
    # points inside the bundle shares no prefix with the bundle's abspath and
    # slips past a prefix test, after which copytree walks into its own output
    # and fails as a raw shutil error rather than a refusal. The self-install
    # guard already resolved; the containment guard has to resolve the same way
    # or the two guards disagree about which one applies.
    real_dest_root = os.path.realpath(dest_root)
    real_bundle = os.path.realpath(bundle)
    if real_bundle == os.path.realpath(dest):
        raise BundleError(f"the bundle is already at the install target: {dest}")
    if real_dest_root == real_bundle \
            or real_dest_root.startswith(real_bundle + os.sep):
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
    # Create the staging root ourselves at 0700 rather than letting copytree
    # make it with the source's mode, and re-assert it the moment copytree
    # returns. A source whose directories are group/other-writable would
    # otherwise leave a reachable world-writable tree in the shared destination
    # while this run copies, fingerprints and validates a 175 MB bundle, and any
    # local user could add or replace a file in it before the commit rename
    # publishes it. copytree copies the source directory's mode onto the
    # destination root as its last act, so the pre-create alone only protects
    # the copy itself; the re-assert is what keeps the tree private for the rest
    # of the pass. Nothing else in the destination can reach the inner
    # directories while the root is 0700, whatever modes they carry, so the
    # residual window is the single statement between copytree's final copystat
    # and this chmod. _make_traversable opens the tree to 0755 only once the
    # copy is validated and about to be committed.
    os.makedirs(staged, 0o700)
    try:
        before = _source_fingerprint(bundle)
        shutil.copytree(bundle, staged, symlinks=True, dirs_exist_ok=True)
        _set_mode(staged, 0o700)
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
        # Validate the staged copy before anything chmods inside it, not after.
        # This used to run last, and _normalize_executable ran before it, so the
        # chmod that can follow a symlinked Contents/MacOS rewrote a file outside
        # the bundle and only then was told the bundle was unacceptable. The
        # refusal is not a remedy: the mode change outside the bundle is already
        # done and nothing rolls it back.
        #
        # It also has to run before the executable is normalised for the other
        # reason: this is the check that the staged tree still has an executable
        # at all, and it describes the copy that is about to replace the
        # installed app, not just the source checked before copying. If the
        # executable was removed from the source after that early check, both
        # fingerprints describe the same incomplete tree and the comparison
        # passes; re-checking the staged copy is what keeps a bundle with no
        # executable from being published.
        _require_bundle_layout(staged)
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
        _swap_in(staged, dest, before_swap)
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
