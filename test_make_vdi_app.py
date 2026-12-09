"""Tests for make_vdi_app.py (the macOS .app wrapper for cv4pve-vdi).

Value: protects=a wrapped cv4pve-vdi launches without a Terminal window and
carries an icon, and a failed rebuild never costs the user the app they
already have; fails_when=the Info.plist loses CFBundleExecutable/PackageType
(so LaunchServices treats it as a bare tool again), the icon step is skipped,
install() clobbers the wrong path, or a bundle is mutated in place so a
mid-build failure leaves a plist-less directory; why_new=no prior code produced
a bundle; seam=real filesystem in a temp dir, codesign/iconutil/sips run for
real when present and are skipped (not faked) when absent; no_claim=macOS
LaunchServices behavior itself, or that a specific macOS version renders the
icon a given way.

Platform note: the tests that need iconutil, codesign, or sips skip when those
are absent, and the two SVG tests skip without ImageMagick. ImageMagick is not
installed by CI on either platform, so the SVG rasterization command is the one
piece of this module that no CI leg exercises; the .png path, which uses sips
and runs on the macOS leg, covers the same iconset table and iconutil call.
The Linux leg proves nothing about rasterization or signing at all, and
uniquely proves that the codesign call is guarded by a presence check.
"""

import contextlib
import io
import os
import plistlib
import shutil
import signal
import stat
import struct
import subprocess
import sys
import tempfile
import time
import unittest
from unittest import mock

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))
import make_vdi_app as mva  # noqa: E402

_HAVE_ICONUTIL = shutil.which("iconutil") is not None
_HAVE_MAGICK = shutil.which("magick") is not None
_HAVE_CODESIGN = shutil.which("codesign") is not None
_HAVE_SIPS = shutil.which("sips") is not None
_HAVE_CC = shutil.which("cc") is not None


def _fake_binary(path, mode=0o755):
    # A real Mach-O is not needed to exercise the bundling logic; the script
    # only copies and chmods the bytes. A tiny shell script is executable.
    with open(path, "w") as fh:
        fh.write("#!/bin/sh\nexit 0\n")
    os.chmod(path, mode)


def _untraversable_dirs(bundle):
    """Every directory in the bundle, the root included, that other users
    cannot read or enter.

    A published app has to be traversable by the desktop user, not just by
    whoever ran the installer. The root is checked because the test process owns
    it: an owner-only .app still walks fine from inside the test and still
    cannot be opened by the person sitting at the machine."""
    offenders = []
    for parent, dirnames, _ in os.walk(bundle):
        for name in [os.curdir] + dirnames:
            path = os.path.normpath(os.path.join(parent, name))
            mode = stat.S_IMODE(os.stat(path).st_mode)
            if not (mode & stat.S_IROTH and mode & stat.S_IXOTH):
                offenders.append((os.path.relpath(path, bundle), oct(mode)))
    return offenders


def _fixture_pid(offset):
    """A pid for a scratch-name fixture that is not this process's own.

    The sweep spares an entry whose owner pid equals os.getpid() without asking
    whether it is alive, so a fixture that happens to land on the runner's pid
    silently exercises the wrong branch. Stepping forward from the current pid
    and wrapping at the macOS ceiling keeps the fixture a different process."""
    candidate = os.getpid() + offset
    if candidate > mva._MAX_PID:
        candidate -= mva._MAX_PID
    return candidate


def _no_live_scratch_owners(case):
    """Make every pid except this process's look dead for the duration.

    Sweep tests name scratch entries after pids that only exist in the test.
    Whether the host happens to have those pids allocated
    decides whether the sweep spares or deletes them, so an unmocked run passes
    or fails depending on the machine. Defaulting every foreign pid to dead
    makes the sweep's ownership rule the thing under test. Tests that care about
    a live owner install their own mock on top of this one, which takes
    precedence for the duration of the with-block."""
    patcher = mock.patch.object(mva, "_pid_alive", return_value=False)
    patcher.start()
    case.addCleanup(patcher.stop)


def _live_owner_pids(*pids):
    """A context manager declaring exactly these pids alive and older than any
    entry they own.

    Both halves are needed. _pid_alive alone is not the whole decision: the
    sweep also asks how long the process has been running, and treats a process
    younger than the entry as a recycled pid. Mocking only the first half would
    let a test pass by falling through the "cannot tell, spare it" branch
    instead of proving the live-owner rule."""

    @contextlib.contextmanager
    def manager():
        wanted = set(pids)
        with mock.patch.object(mva, "_pid_alive",
                               side_effect=lambda pid: pid in wanted), \
                mock.patch.object(mva, "_process_age_seconds",
                                  return_value=86400.0):
            yield

    return manager()


def _set_exe_name(bundle, name):
    """Rewrite the bundle's Info.plist CFBundleExecutable to `name`."""
    plist = os.path.join(bundle, "Contents", "Info.plist")
    with open(plist, "rb") as fh:
        info = plistlib.load(fh)
    info["CFBundleExecutable"] = name
    with open(plist, "wb") as fh:
        plistlib.dump(info, fh)


def _exe_links_out(bundle):
    """Replace the bundle's executable with a relative link to a file outside
    the bundle, which is the shape copytree preserves as a link."""
    macos = os.path.join(bundle, "Contents", "MacOS")
    outside = os.path.join(os.path.dirname(bundle), "stray-binary")
    shutil.copy2(os.path.join(macos, "cv4pve-vdi"), outside)
    os.unlink(os.path.join(macos, "cv4pve-vdi"))
    os.symlink(os.path.relpath(outside, macos),
               os.path.join(macos, "cv4pve-vdi"))


def _fake_icns(path, payload=None):
    """A structurally valid ICNS: magic, a matching length, and one image
    representation. The default payload is a single ic07 (128px) entry with a
    stub body, which is enough for the copy-through path and for the
    representation check; it is not a decodable image."""
    if payload is None:
        body = b"\0" * 16
        payload = b"ic07" + struct.pack(">I", 8 + len(body)) + body
    with open(path, "wb") as fh:
        fh.write(b"icns" + struct.pack(">I", 8 + len(payload)) + payload)


def _png(path, px=64, height=None):
    """A real PNG of the requested size. sips ships with macOS and is the only
    rasterizer available on the CI macOS runner, so it is also what the .png
    branch uses."""
    height = px if height is None else height
    # The PPM seed is written beside the output so it lands in the test's own
    # temp dir and is removed with it, rather than in a shared cache.
    seed = path + ".ppm"
    with open(seed, "wb") as fh:
        fh.write(b"P6\n%d %d\n255\n" % (px, height))
        fh.write(bytes([0x1A, 0x42, 0x69] * px * height))
    try:
        subprocess.run(["sips", "-s", "format", "png", "--out", path, seed],
                       check=True, capture_output=True)
    finally:
        os.unlink(seed)


class IconSetTableTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_every_required_iconset_name_is_present(self):
        # Value: protects=iconutil getting all ten members it demands, each
        # base size plus its double-resolution partner; fails_when=a filename
        # is misspelled or lost, which iconutil accepts silently and then drops
        # that representation from the .icns with no warning; why_new=a mangled
        # filename produced a five-representation icon that looked like a
        # success; seam=none; no_claim=that iconutil renders the icon well
        names = [n for n, _ in mva.ICONSET_SIZES]
        self.assertEqual(len(names), 10)
        self.assertEqual(len(set(names)), 10, "iconset filenames must be unique")
        for px in (16, 32, 128, 256, 512):
            self.assertIn(f"icon_{px}x{px}.png", names)
            self.assertIn(f"icon_{px}x{px}{mva._RETINA}.png", names)
        self.assertEqual([px for _, px in mva.ICONSET_SIZES],
                         [16, 32, 32, 64, 128, 256, 256, 512, 512, 1024])

    @unittest.skipUnless(_HAVE_ICONUTIL, "iconutil not present")
    def test_icns_carries_the_full_representation_set(self):
        # Value: protects=the built .icns actually holding the large sizes, not
        # just the five legacy ones; fails_when=an iconset member is named so
        # iconutil does not recognise it, and it is skipped without a word;
        # why_new=the silent-skip failure mode is invisible to a size check
        # alone; seam=real iconutil; no_claim=how macOS picks a representation
        png = os.path.join(self.tmp, "icon.png")
        _png(png, 1024)
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        icns = mva.build_icns(png, work)
        with open(icns, "rb") as fh:
            data = fh.read()
        self.assertEqual(data[:4], b"icns")
        found = set()
        off = 8
        while off + 8 <= len(data):
            kind = data[off:off + 4]
            length = struct.unpack(">I", data[off + 4:off + 8])[0]
            if length < 8 or off + length > len(data):
                break
            found.add(kind.decode("latin1"))
            off += length
        # ic04/05/07/08/09 are 16/32/128/256/512 and ic10..ic14 are the
        # double-resolution members; a lost double-resolution name shows up as
        # their absence.
        self.assertTrue({"ic04", "ic05", "ic07", "ic08", "ic09"} <= found,
                        f"missing base representations: {sorted(found)}")
        self.assertTrue({"ic10", "ic11", "ic12", "ic13", "ic14"} <= found,
                        f"missing double-resolution representations: "
                        f"{sorted(found)}")


def _distinct_colours(png_path):
    """Count distinct colours in a PNG, via an uncompressed BMP that can be
    read without a codec. Used to tell a padded iconset member (source colour
    plus pad colour) from a stretched one (a solid source filling the frame)."""
    with tempfile.TemporaryDirectory() as work:
        bmp = os.path.join(work, "x.bmp")
        subprocess.run(["sips", "-s", "format", "bmp", "--out", bmp, png_path],
                       check=True, capture_output=True)
        with open(bmp, "rb") as fh:
            data = fh.read()
    offset = struct.unpack("<I", data[10:14])[0]
    width = struct.unpack("<i", data[18:22])[0]
    height = struct.unpack("<i", data[22:26])[0]
    bits = struct.unpack("<H", data[28:30])[0]
    if bits != 24:
        raise unittest.SkipTest(f"sips wrote a {bits}-bit BMP, not 24")
    stride = (width * 3 + 3) // 4 * 4
    rows = abs(height)
    # A negative height means the rows are stored top-down.
    top_down = height < 0
    colours = set()
    for y in range(rows):
        row = y if top_down else rows - 1 - y
        start = offset + row * stride
        for x in range(width):
            o = start + x * 3
            colours.add(data[o:o + 3])
    return len(colours)


class PlistTests(unittest.TestCase):
    def test_plist_keys_that_keep_launchservices_from_terminal(self):
        # Value: protects=CFBundleExecutable/PackageType=APPL/Identifier are
        # present, the trio that makes LaunchServices treat the directory as an
        # application rather than a bare unix executable (Terminal host);
        # fails_when=any is dropped or PackageType changes; why_new=the whole
        # point of the bundle; seam=none; no_claim=LaunchServices internals
        d = mva.plist_dict("9.9.9")
        self.assertEqual(d["CFBundleExecutable"], "cv4pve-vdi")
        self.assertEqual(d["CFBundleName"], "cv4pve-vdi")
        self.assertEqual(d["CFBundlePackageType"], "APPL")
        self.assertEqual(d["CFBundleIdentifier"], "se.corsinvest.cv4pve-vdi")
        self.assertEqual(d["CFBundleIconFile"], "AppIcon")
        self.assertTrue(d["NSHighResolutionCapable"])
        # A version other than DEFAULT_VERSION, so a hardcoded plist that
        # ignores the argument cannot pass.
        self.assertNotEqual("9.9.9", mva.DEFAULT_VERSION)
        self.assertEqual(d["CFBundleShortVersionString"], "9.9.9")
        self.assertEqual(d["CFBundleVersion"], "9.9.9")

    def test_version_must_be_dotted_integers(self):
        # Value: protects=LaunchServices reading the version back as a version,
        # since it parses CFBundleVersion as up to three period-separated
        # integers; fails_when=only XML-legality is checked, so "1.8.0-beta" or
        # "v1.8.0" is written to the plist and then silently misread in Get
        # Info, with nothing telling the operator the flag was wrong;
        # why_new=the first version check existed only to stop plistlib raising,
        # which is a weaker property than the plist being correct;
        # seam=plist_dict called directly; no_claim=that LaunchServices renders
        # any particular valid version in any particular way
        # CFBundleVersion keeps the input verbatim; CFBundleShortVersionString is
        # Apple's three-component release key, so a short form is padded out.
        for good, short in (("1.8.0", "1.8.0"), ("9.9.9", "9.9.9"),
                            ("1", "1.0.0"), ("1.8", "1.8.0"),
                            ("0.0.1", "0.0.1")):
            d = mva.plist_dict(good)
            self.assertEqual(d["CFBundleVersion"], good)
            self.assertEqual(d["CFBundleShortVersionString"], short)
        for bad in ("1.8.0-beta", "v1.8.0", "1.8.0.1", "", " ", "1..8",
                    "1.8.", "1 . 8", "\u0661.8.0", "1.0\x01", "1.8\n",
                    "1.8.1\n", None, 18, b"1.8.0"):
            with self.assertRaises(mva.BundleError, msg=repr(bad)):
                mva.plist_dict(bad)

    def test_no_icon_key_when_no_icon_bundled(self):
        # Value: protects=CFBundleIconFile is absent when no icon was built,
        # so LaunchServices falls back to the generic icon instead of a broken
        # one; fails_when=the key is emitted unconditionally; why_new=a plist
        # naming a missing AppIcon.icns renders as a broken icon; seam=none;
        # no_claim=LaunchServices icon fallback itself
        d = mva.plist_dict("1.8.0", has_icon=False)
        self.assertNotIn("CFBundleIconFile", d)
        self.assertEqual(d["CFBundleExecutable"], "cv4pve-vdi")


class BuildBundleTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.binary = os.path.join(self.tmp, "cv4pve-vdi")
        _fake_binary(self.binary)
        _no_live_scratch_owners(self)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_bundle_layout_and_plist(self):
        # Value: protects=Contents/MacOS/cv4pve-vdi + Info.plist exist and the
        # executable keeps its name and mode; fails_when=the executable is
        # misnamed (LaunchServices then refuses the bundle) or non-executable;
        # why_new=first bundle code; seam=none; no_claim=codesign validity
        bundle = mva.build_bundle(self.binary, self.tmp, version="1.8.0")
        exe = os.path.join(bundle, "Contents", "MacOS", "cv4pve-vdi")
        self.assertTrue(os.path.isfile(exe))
        self.assertTrue(os.access(exe, os.X_OK))
        with open(os.path.join(bundle, "Contents", "Info.plist"), "rb") as fh:
            d = plistlib.load(fh)
        self.assertEqual(d["CFBundleExecutable"], "cv4pve-vdi")

    def test_existing_bundle_is_replaced_not_merged(self):
        # Value: protects=a rebuild starts from an empty bundle so a stale
        # icon or plist cannot survive; fails_when=the swap keeps the old tree
        # or merges into it; why_new=the update path is the common one;
        # seam=none; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        stale = os.path.join(bundle, "Contents", "Resources", "STALE.icns")
        with open(stale, "w") as fh:
            fh.write("old")
        mva.build_bundle(self.binary, self.tmp)
        self.assertFalse(os.path.exists(stale))

    def test_bundle_without_icon_omits_the_icon_key(self):
        # Value: protects=a bundle built with no --icon has no CFBundleIconFile
        # in its plist; fails_when=build_bundle passes has_icon=True regardless
        # of whether it copied an .icns; why_new=the no-icon path is the one a
        # user hits when ImageMagick is missing; seam=none; no_claim=icon render
        bundle = mva.build_bundle(self.binary, self.tmp)
        with open(os.path.join(bundle, "Contents", "Info.plist"), "rb") as fh:
            d = plistlib.load(fh)
        self.assertNotIn("CFBundleIconFile", d)
        self.assertFalse(os.path.exists(
            os.path.join(bundle, "Contents", "Resources", "AppIcon.icns")))

    def test_non_executable_binary_raises(self):
        # Value: protects=the executable-bit half of the binary guard, so a
        # directory listing typo or a downloaded-but-never-chmodded file fails
        # clearly; fails_when=the guard weakens to isfile alone; why_new=the
        # only prior test used a nonexistent path, leaving os.access untested;
        # seam=real chmod; no_claim=none
        plain = os.path.join(self.tmp, "not-executable")
        _fake_binary(plain, mode=0o644)
        with self.assertRaises(mva.BundleError):
            mva.build_bundle(plain, self.tmp)

    @unittest.skipUnless(_HAVE_CODESIGN and _HAVE_CC,
                         "codesign and a C compiler are not both present")
    def test_already_signed_macho_binary_is_resigned(self):
        # Value: protects=the real input shape, a signed Mach-O, which needs
        # codesign --force to be re-signed at all; fails_when=--force is
        # dropped, which the shell-script fixture hides because codesign takes
        # a different path for a non-Mach-O payload; why_new=upstream ships a
        # signed single-file executable and the suite was green without
        # --force; seam=a fixture compiled and ad-hoc signed in the test;
        # no_claim=that the wrapped binary is the real cv4pve-vdi
        src = os.path.join(self.tmp, "hello.c")
        with open(src, "w") as fh:
            fh.write("int main(void) { return 0; }\n")
        real = os.path.join(self.tmp, "cv4pve-vdi-real")
        subprocess.run(["cc", src, "-o", real], check=True,
                       capture_output=True)
        subprocess.run(["codesign", "--force", "--sign", "-", real],
                       check=True, capture_output=True)
        bundle = mva.build_bundle(real, self.tmp)
        codesign_check = subprocess.run(["codesign", "-v", bundle],
                                        check=False, capture_output=True,
                                        text=True)
        self.assertEqual(codesign_check.returncode, 0,
                         codesign_check.stderr)
        # The bundle's payload really is Mach-O, unlike the shell fixture.
        with open(os.path.join(bundle, "Contents", "MacOS",
                               "cv4pve-vdi"), "rb") as fh:
            self.assertIn(fh.read(4), (b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe",
                                       b"\x7fELF"))

    def test_missing_binary_raises(self):
        # Value: protects=a typo'd --binary fails with one clear error, not a
        # half-built bundle; fails_when=the isfile/access guard is removed;
        # why_new=guard coverage; seam=none; no_claim=none
        with self.assertRaises(mva.BundleError):
            mva.build_bundle(os.path.join(self.tmp, "nope"), self.tmp)

    def test_binary_inside_an_existing_bundle_survives(self):
        # Value: protects=re-wrapping a binary that lives inside a bundle the
        # script previously made; the source is copied before the old bundle is
        # removed; fails_when=the old bundle is deleted before the copy, which
        # destroys the only copy of the binary; why_new=--out pointing at the
        # build dir is how a re-wrap with an added icon is invoked; seam=none;
        # no_claim=none
        built = mva.build_bundle(self.binary, self.tmp)
        inner = os.path.join(built, "Contents", "MacOS", "cv4pve-vdi")
        mva.build_bundle(inner, self.tmp)
        self.assertTrue(os.path.isfile(inner))

    def test_failed_icon_build_leaves_the_previous_bundle_intact(self):
        # Value: protects=a good bundle already at the target when the icon
        # step fails (bad .icns, missing rasterizer); the old app stays
        # launchable instead of becoming a plist-less directory;
        # fails_when=the bundle is assembled in place after the old one is
        # deleted; why_new=the icon step is the most failure-prone stage;
        # seam=build_icns patched to raise; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        plist = os.path.join(bundle, "Contents", "Info.plist")
        with open(plist, "rb") as fh:
            before = fh.read()
        with mock.patch.object(
                mva, "build_icns",
                side_effect=mva.BundleError("icon boom")), \
                self.assertRaises(mva.BundleError):
            mva.build_bundle(self.binary, self.tmp, icon_src="x.svg")
        with open(plist, "rb") as fh:
            self.assertEqual(fh.read(), before)
        self.assertTrue(os.path.isfile(
            os.path.join(bundle, "Contents", "MacOS", "cv4pve-vdi")))

    def test_interrupted_build_leaves_the_previous_bundle_intact(self):
        # Value: protects=Ctrl-C during the swap rolls the previous bundle
        # back rather than leaving nothing at the target; fails_when=_swap_in
        # deletes the old copy before renaming, or only catches OSError;
        # why_new=an interrupt mid-build is the common manual failure;
        # seam=build_icns patched to raise KeyboardInterrupt; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        with mock.patch.object(mva, "build_icns",
                               side_effect=KeyboardInterrupt()), \
                self.assertRaises(KeyboardInterrupt):
            mva.build_bundle(self.binary, self.tmp, icon_src="x.png")
        self.assertTrue(os.path.isfile(
            os.path.join(bundle, "Contents", "Info.plist")))

    def test_interrupt_after_the_move_aside_restores_the_previous_bundle(self):
        # Value: protects=the exact window the rollback exists for: the old
        # bundle has already been renamed to its backup name and the interrupt
        # lands before the new one is renamed in, so the target is empty and the
        # only copy of the app is under a scratch name; fails_when=_swap_in's
        # rollback is removed, or only catches OSError rather than
        # BaseException; why_new=the sibling test interrupts build_icns, which
        # runs before _swap_in at all, so it passes against a _swap_in with no
        # rollback whatsoever; seam=os.rename wrapped to perform the real first
        # rename then raise; no_claim=that the interrupt lands on a particular
        # bytecode
        bundle = mva.build_bundle(self.binary, self.tmp)
        marker = os.path.join(bundle, "Contents", "Resources", "OLD-ONLY")
        with open(marker, "w") as fh:
            fh.write("only the previous bundle has this")
        real_rename = os.rename
        calls = []

        def rename_after_move(src, dst):
            # Let the move-aside happen for real, interrupt at the commit
            # rename, and let any later rename (the rollback's own) through,
            # since this mock replaces os.rename for the whole call.
            calls.append((src, dst))
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real_rename(src, dst)

        with mock.patch.object(mva.os, "rename", rename_after_move), \
                self.assertRaises(KeyboardInterrupt):
            mva.build_bundle(self.binary, self.tmp)
        self.assertTrue(os.path.isfile(marker),
                        "the previous bundle was not restored to the target")
        self.assertEqual(
            [e for e in os.listdir(self.tmp)
             if e.startswith(mva._SCRATCH_PREFIX)], [],
            "the moved-aside copy survived the rollback")

    def test_published_bundle_is_world_traversable(self):
        # Value: protects=Finder and the desktop user being able to open the
        # app at all. The stage comes from TemporaryDirectory at 0700 and
        # _swap_in renames that directory into place, and the inner directories
        # come from os.makedirs under whatever umask the caller happens to have;
        # fails_when=only the bundle root is chmod-ed, so Contents and
        # Contents/MacOS stay 0700 under a restrictive umask and the published
        # app cannot be launched by anyone else even though --install reported
        # success; why_new=the mode was inherited from a helper chosen for its
        # cleanup, not for its permissions, and the first fix corrected only the
        # directory the fix author happened to stat; seam=real build_bundle
        # under a forced 0o077 umask, then os.stat on every directory in the
        # bundle; no_claim=that every regular file is world-readable
        bundle = self._build_under_umask(0o077)
        self.assertEqual([], _untraversable_dirs(bundle),
                         "published bundle has directories other users cannot traverse")

    def _build_under_umask(self, mask):
        """build_bundle with the process umask forced, then restore it."""
        previous = os.umask(mask)
        try:
            return mva.build_bundle(self.binary, self.tmp)
        finally:
            os.umask(previous)

    def test_rewrap_recovers_a_backup_before_checking_the_source(self):
        # Value: protects=the common rewrap, where --binary points at the
        # executable inside the existing bundle, surviving a previous run that
        # was killed between its two renames; in that state the executable is
        # sitting in the moved-aside backup, so validating the source first
        # fails "binary not found" and never reaches the recovery that would
        # have put it back; fails_when=the source check runs before the sweep;
        # why_new=the recovery branch is new, and its interaction with the
        # source path was not considered; seam=real build_bundle against a
        # hand-made post-crash state; no_claim=that the recovered bundle is the
        # version the user wanted
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        self.assertTrue(os.path.isfile(exe))
        backup = os.path.join(self.tmp, mva._scratch_name("old", 5150))
        os.rename(bundle, backup)
        self.assertFalse(os.path.exists(exe),
                         "the source should be gone before recovery")
        # The restore warning is the point of this path, so capture it rather
        # than let it print during the suite.
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            rebuilt = mva.build_bundle(exe, self.tmp)
        self.assertIn("interrupted mid-swap", captured.getvalue())
        self.assertTrue(os.path.isfile(
            os.path.join(rebuilt, "Contents", "Info.plist")))

    def test_no_scratch_left_beside_the_bundle(self):
        # Value: protects=a successful build leaves only cv4pve-vdi.app in the
        # output dir, so repeated builds do not accumulate .app.new/.app.old
        # litter; fails_when=the swap forgets to remove its backup;
        # why_new=the swap introduces two transient names; seam=none;
        # no_claim=none
        mva.build_bundle(self.binary, self.tmp)
        mva.build_bundle(self.binary, self.tmp)
        # os.listdir returns entries in arbitrary order, so this compares as a
        # multiset; an ordered assertEqual would fail on a filesystem that
        # happens to list the app before the binary.
        self.assertCountEqual(
            [e for e in os.listdir(self.tmp) if e.startswith("cv4pve-vdi")],
            ["cv4pve-vdi", "cv4pve-vdi.app"])

    def test_executable_mode_is_normalized(self):
        # Value: protects=the bundled executable is 0755 whatever the source's
        # mode was, so a setuid or group-writable source is not reproduced
        # inside /Applications; fails_when=copy2's preserved mode is left
        # alone; why_new=copy2 carries mode bits by default; seam=real chmod;
        # no_claim=none
        odd = os.path.join(self.tmp, "odd-binary")
        _fake_binary(odd, mode=0o4755)
        bundle = mva.build_bundle(odd, self.tmp)
        mode = os.stat(os.path.join(bundle, "Contents", "MacOS",
                                    "cv4pve-vdi")).st_mode & 0o7777
        self.assertEqual(mode, 0o755)

    def test_quarantined_source_is_reported(self):
        # Value: protects=a warning when the wrapped binary carries the
        # quarantine attribute, since Gatekeeper then prompts on every launch
        # and the bundle stops doing its one job; fails_when=the check is
        # dropped or the attribute is cleared silently; why_new=a downloaded
        # binary is the common input for a re-wrap; seam=xattr patched to
        # report the attribute; no_claim=Gatekeeper's own behavior
        bundle = mva.build_bundle(self.binary, self.tmp)
        captured = io.StringIO()
        with mock.patch.object(mva, "_have", lambda t: True), \
                mock.patch.object(
                    mva.subprocess, "run",
                    return_value=subprocess.CompletedProcess(
                        [], 0, stdout="0181;deadbeef;Chrome;\n",
                        stderr="")) as run, \
                contextlib.redirect_stderr(captured):
            mva._warn_quarantine(bundle)
        self.assertTrue(run.called)
        self.assertIn("com.apple.quarantine", captured.getvalue())

    def test_clean_source_is_not_reported(self):
        # Value: protects=a locally built binary from a warning it does not
        # need; fails_when=the returncode is ignored and the warning always
        # prints; why_new=the noisy-warning class of defect; seam=xattr
        # patched to report absence; no_claim=Gatekeeper's own behavior
        bundle = mva.build_bundle(self.binary, self.tmp)
        captured = io.StringIO()
        with mock.patch.object(mva, "_have", lambda t: True), \
                mock.patch.object(
                    mva.subprocess, "run",
                    return_value=subprocess.CompletedProcess(
                        [], 1, stdout="", stderr="No such attribute")) as run, \
                contextlib.redirect_stderr(captured):
            mva._warn_quarantine(bundle)
        self.assertTrue(run.called)
        self.assertEqual(captured.getvalue(), "")

    @unittest.skipUnless(_HAVE_CODESIGN, "codesign not present")
    def test_bundle_is_adhoc_signed(self):
        # Value: protects=the finished bundle passes codesign -v, so
        # Gatekeeper runs it for the building user; fails_when=the codesign
        # step is dropped; why_new=signing is required on Apple Silicon;
        # seam=none; no_claim=a Developer ID / notarized signature
        bundle = mva.build_bundle(self.binary, self.tmp)
        subprocess.run(["codesign", "-v", bundle], check=True,
                       capture_output=True)


class IconTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.binary = os.path.join(self.tmp, "cv4pve-vdi")
        _fake_binary(self.binary)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    @unittest.skipUnless(_HAVE_ICONUTIL and _HAVE_MAGICK,
                         "iconutil/magick not present")
    def test_svg_icon_produces_icns_in_bundle(self):
        # Value: protects=an .svg source rasterizes to the full iconset and
        # lands as Resources/AppIcon.icns; fails_when=an iconset size is
        # missing (iconutil then rejects the set) or the copy is skipped;
        # why_new=the icon is half the feature; seam=none; no_claim=icon art
        svg = os.path.join(self.tmp, "icon.svg")
        with open(svg, "w") as fh:
            fh.write('<svg xmlns="http://www.w3.org/2000/svg" '
                     'viewBox="0 0 100 100">'
                     '<circle cx="50" cy="50" r="50" fill="#1a4269"/></svg>')
        bundle = mva.build_bundle(self.binary, self.tmp, icon_src=svg)
        icns = os.path.join(bundle, "Contents", "Resources", "AppIcon.icns")
        self.assertTrue(os.path.isfile(icns))
        self.assertGreater(os.path.getsize(icns), 1000)

    @unittest.skipUnless(_HAVE_ICONUTIL and _HAVE_MAGICK,
                         "iconutil/magick not present")
    def test_non_square_svg_still_builds(self):
        # Value: protects=a wide logo SVG (the likely real input) still yields
        # an .icns instead of iconutil's causeless "Failed to generate ICNS";
        # fails_when=the SVG is resized without being padded to square, so
        # iconset members come out 16x5 and 1024x307; why_new=non-square art
        # is normal; seam=none; no_claim=that the padding looks good
        svg = os.path.join(self.tmp, "wide.svg")
        with open(svg, "w") as fh:
            fh.write('<svg xmlns="http://www.w3.org/2000/svg" width="200" '
                     'height="60" viewBox="0 0 200 60">'
                     '<rect width="200" height="60" fill="#1a4269"/></svg>')
        bundle = mva.build_bundle(self.binary, self.tmp, icon_src=svg)
        self.assertGreater(os.path.getsize(
            os.path.join(bundle, "Contents", "Resources", "AppIcon.icns")),
            1000)

    @unittest.skipUnless(_HAVE_SIPS, "sips not present")
    def test_png_icon_produces_icns_in_bundle(self):
        # Value: protects=the .png path, the only rasterizer that ships with
        # macOS and the one available on the CI macOS runner; fails_when=the
        # png branch is dropped or its iconset names change; why_new=no prior
        # test exercised sips at all; seam=none; no_claim=icon art
        png = os.path.join(self.tmp, "icon.png")
        _png(png)
        bundle = mva.build_bundle(self.binary, self.tmp, icon_src=png)
        icns = os.path.join(bundle, "Contents", "Resources", "AppIcon.icns")
        self.assertTrue(os.path.isfile(icns))
        self.assertGreater(os.path.getsize(icns), 1000)

    def test_prebuilt_icns_is_copied_through(self):
        # Value: protects=a caller-supplied .icns being used verbatim, the path
        # that needs no rasterizer; fails_when=the .icns branch is removed or
        # the file is re-encoded; why_new=svg needs magick, icns must not;
        # seam=none; no_claim=that the icon renders. Ungated: this branch calls
        # no external tool, so the Linux leg can and does prove it.
        icns_src = os.path.join(self.tmp, "given.icns")
        _fake_icns(icns_src)
        with open(icns_src, "rb") as fh:
            want = fh.read()
        bundle = mva.build_bundle(self.binary, self.tmp, icon_src=icns_src)
        out = os.path.join(bundle, "Contents", "Resources", "AppIcon.icns")
        with open(out, "rb") as fh:
            self.assertEqual(fh.read(), want)

    def test_icns_with_a_trailing_bad_entry_is_refused(self):
        # Value: protects=a container that is truncated in the middle of its
        # entry table being refused rather than accepted for the images that
        # happened to be complete; fails_when=the walk stops at the first entry
        # whose length overruns the file and reports the count so far, so a
        # half-written icon is bundled and the plist advertises it as AppIcon;
        # why_new=the header's declared total length can be exactly right while
        # an inner entry lies about its own, which the header check cannot see;
        # seam=hand-built container with one good image then one overrunning
        # entry, both under a correct header; no_claim=that the images counted
        # are decodable
        good = b"ic07" + struct.pack(">I", 8 + 16) + b"\0" * 16
        overrunning = b"ic08" + struct.pack(">I", 8 + 100000)
        payload = good + overrunning
        path = os.path.join(self.tmp, "half-written.icns")
        with open(path, "wb") as fh:
            fh.write(b"icns" + struct.pack(">I", 8 + len(payload)) + payload)
        self.assertEqual(os.path.getsize(path), 8 + len(payload),
                         "the header must be truthful for this to be the "
                         "inner-entry defect rather than the header one")
        with self.assertRaises(mva.BundleError) as ctx:
            mva.build_icns(path, self.tmp)
        self.assertIn("does not match the file size", str(ctx.exception))

    def test_non_icns_bytes_are_refused(self):
        # Value: protects=a PNG or JPEG named .icns is rejected at the door
        # instead of being bundled and rendering broken; fails_when=the .icns
        # branch copies without checking the magic; why_new=renamed art files
        # are a common mistake; seam=none; no_claim=deep ICNS validation
        bogus = os.path.join(self.tmp, "really-a-png.icns")
        with open(bogus, "wb") as fh:
            fh.write(b"\x89PNG\r\n\x1a\n" + b"\0" * 2000)
        with self.assertRaises(mva.BundleError) as ctx:
            mva.build_icns(bogus, self.tmp)
        self.assertIn("not an ICNS", str(ctx.exception))

    def test_truncated_icns_is_refused(self):
        # Value: protects=a half-downloaded .icns failing with a message naming
        # the size mismatch; fails_when=only the 4-byte magic is checked;
        # why_new=the header length is free to check and catches the rest;
        # seam=none; no_claim=that a container whose lengths all add up is
        # semantically sound (the representation check covers that)
        short = os.path.join(self.tmp, "short.icns")
        with open(short, "wb") as fh:
            fh.write(b"icns" + struct.pack(">I", 4096) + b"\0" * 100)
        with self.assertRaises(mva.BundleError) as ctx:
            mva.build_icns(short, self.tmp)
        self.assertIn("truncated", str(ctx.exception))

    def test_icns_with_no_image_is_refused(self):
        # Value: protects=a .icns that is a valid container but holds no image
        # representation being rejected, rather than bundled and advertised as
        # AppIcon where it renders as a broken icon; fails_when=only the magic
        # and the header length are checked, which an eight-byte file whose
        # header declares eight bytes passes; why_new=the header check was the
        # whole validation until this; seam=_require_icns_magic and the table
        # walker against a hand-built container; no_claim=that the representations
        # found are decodable images
        empty = os.path.join(self.tmp, "empty.icns")
        with open(empty, "wb") as fh:
            fh.write(b"icns" + struct.pack(">I", 8))
        with self.assertRaises(mva.BundleError) as ctx:
            mva.build_icns(empty, self.tmp)
        self.assertIn("no image representation", str(ctx.exception))
        # A container with one entry passes the same check.
        ok = os.path.join(self.tmp, "one.icns")
        _fake_icns(ok)
        mva._require_icns_magic(ok)

    def test_icns_with_only_metadata_is_refused(self):
        # Value: protects=a container whose sole entry is the 'info' metadata
        # block being refused rather than counted as an image; fails_when=the
        # entry walk counts every entry, so an info-only container looks like
        # it has a representation; why_new=iconutil emits an info entry
        # alongside real images, so the walk has to tell it apart and only a
        # container with nothing else exposes the difference; seam=hand-built
        # container with one info entry; no_claim=that macOS ever produces such
        # a file on its own
        meta = os.path.join(self.tmp, "meta-only.icns")
        body = b"<?xml version=\"1.0\"?>"
        payload = b"info" + struct.pack(">I", 8 + len(body)) + body
        with open(meta, "wb") as fh:
            fh.write(b"icns" + struct.pack(">I", 8 + len(payload)) + payload)
        with self.assertRaises(mva.BundleError) as ctx:
            mva.build_icns(meta, self.tmp)
        self.assertIn("no image representation", str(ctx.exception))

    def test_unsupported_icon_extension_is_refused(self):
        # Value: protects=a .jpg or extensionless path fails naming the
        # accepted types; fails_when=dispatch falls through to the PNG branch
        # and dies inside sips with an unrelated message; why_new=the fallback
        # branch used to mean "assume PNG"; seam=none; no_claim=none
        for name in ("icon.jpg", "icon", "notes.txt"):
            src = os.path.join(self.tmp, name)
            with open(src, "wb") as fh:
                fh.write(b"\0" * 32)
            with self.assertRaises(mva.BundleError) as ctx:
                mva.build_icns(src, self.tmp)
            self.assertIn("unsupported icon type", str(ctx.exception))

    @unittest.skipUnless(_HAVE_ICONUTIL and _HAVE_SIPS,
                         "iconutil/sips not present")
    def test_non_square_png_is_padded_not_stretched(self):
        # Value: protects=a wide or tall PNG coming out letterboxed rather than
        # distorted, since sips -z forces both dimensions; fails_when=the
        # iconset step uses -z alone (stretches), or -p alone (pads without
        # scaling, so a small source yields undersized members); why_new=
        # non-square art is the common input and the distortion is silent;
        # seam=a solid non-square source, so a stretched member is one flat
        # colour and a padded one shows the padding; no_claim=that the
        # letterboxing is visually pleasing
        png = os.path.join(self.tmp, "wide.png")
        _png(png, px=200, height=60)
        work = os.path.join(self.tmp, "work")
        os.makedirs(work)
        icns = mva.build_icns(png, work)
        self.assertGreater(os.path.getsize(icns), 1000)
        for name, px in mva.ICONSET_SIZES:
            member = os.path.join(work, "AppIcon.iconset", name)
            out = subprocess.run(
                ["sips", "-g", "pixelWidth", "-g", "pixelHeight", member],
                check=True, capture_output=True, text=True).stdout
            dims = [int(line.split(":")[1]) for line in out.splitlines()
                    if "pixel" in line]
            self.assertEqual(dims, [px, px], f"{name} came out {dims}")
            # A solid source that was stretched to fill a square is one flat
            # colour; padding the aspect ratio leaves the pad colour visible.
            self.assertGreater(
                _distinct_colours(member), 1,
                f"{name} is a flat colour, so the source was stretched to "
                f"fill the square instead of padded")

    @unittest.skipUnless(_HAVE_ICONUTIL, "iconutil not present")
    def test_svg_without_magick_raises_clearly(self):
        # Value: protects=an .svg with no ImageMagick fails with an actionable
        # message instead of a confusing iconutil error; fails_when=the
        # magick-presence guard is removed; why_new=svg is the upstream format;
        # seam=shutil.which patched; no_claim=none
        svg = os.path.join(self.tmp, "icon.svg")
        with open(svg, "w") as fh:
            fh.write("<svg xmlns=\"http://www.w3.org/2000/svg\"/>")
        with mock.patch.object(mva, "_have", lambda t: t != "magick"), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.build_icns(svg, self.tmp)
        self.assertIn("ImageMagick", str(ctx.exception))

    @unittest.skipUnless(_HAVE_SIPS, "sips not present")
    def test_option_like_icon_name_is_not_an_option(self):
        # Value: protects=a source file whose name ImageMagick or sips would
        # read as an option or a coder prefix is staged under a fixed name
        # before either tool sees it; fails_when=the raw user path is passed
        # through as a bare argv element; why_new=downloaded icons get passed
        # in; seam=real sips on a real file; no_claim=ImageMagick's own
        # argument parsing
        weird = os.path.join(self.tmp, "-report.png")
        _png(weird)
        staged = mva._stage_icon(weird, self.tmp)
        self.assertEqual(os.path.basename(staged), "icon-src.png")
        self.assertTrue(os.path.isfile(staged))


class InstallTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.binary = os.path.join(self.tmp, "cv4pve-vdi")
        _fake_binary(self.binary)
        self.dest_root = os.path.join(self.tmp, "apps")
        os.makedirs(self.dest_root)
        _no_live_scratch_owners(self)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_install_copies_bundle_to_dest_root(self):
        # Value: protects=install lands <dest_root>/cv4pve-vdi.app and returns
        # that path; fails_when=the copy or the return path is wrong;
        # why_new=the install step is what the user runs; seam=dest_root
        # injected so the real /Applications is never touched; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertEqual(dest, os.path.join(self.dest_root, "cv4pve-vdi.app"))
        self.assertTrue(os.path.isfile(
            os.path.join(dest, "Contents", "Info.plist")))

    def test_before_swap_hook_abort_leaves_dest_intact(self):
        # Value: protects=the installed app when a caller-side guard refuses
        # at the last moment (install.sh passes one that refuses while the
        # app is running again); fails_when=the hook runs after the move
        # aside, or its refusal is swallowed and the swap commits anyway;
        # why_new=the quit-to-swap window is where a relaunch used to be
        # swapped out from under a live process; seam=dest_root injected,
        # hook raises BundleError; no_claim=that install.sh's guard detects
        # every launch form.
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        marker = os.path.join(dest, "Contents", "Resources", "GOOD")
        with open(marker, "w") as fh:
            fh.write("installed")

        def refuse():
            raise mva.BundleError("started again")

        with self.assertRaises(mva.BundleError):
            mva.install(bundle, dest_root=self.dest_root, before_swap=refuse)
        with open(marker, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "installed")

    def test_install_lock_contention_refused(self):
        # Value: protects=two concurrent installs into one destination from
        # interleaving staging copies and swaps; fails_when=the lock is not
        # taken, or is keyed wrong so holders never contend; why_new=the
        # pid-suffixed staging names stop byte mixing but not swap ordering;
        # seam=the lock file is held with flock in this process, keyed the
        # same way _acquire_install_lock keys it; no_claim=locks held by
        # install.sh, which derives the same key in shell.
        import fcntl
        import hashlib

        bundle = mva.build_bundle(self.binary, self.tmp)
        lock_dir = os.path.join(tempfile.gettempdir(), "cv4pve-vdi-locks")
        os.makedirs(lock_dir, exist_ok=True)
        key = hashlib.sha256(
            os.path.realpath(self.dest_root).encode("utf-8")).hexdigest()[:16]
        fd = os.open(os.path.join(lock_dir, key + ".lock"),
                     os.O_CREAT | os.O_RDWR, 0o600)
        self.addCleanup(os.close, fd)
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        with self.assertRaises(mva.BundleError) as caught:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("another install", str(caught.exception))
        self.assertFalse(os.path.exists(
            os.path.join(self.dest_root, "cv4pve-vdi.app")))

    def test_lock_dir_symlink_refused(self):
        # Value: protects=the install lock from a pre-planted symlink in the
        # shared temp namespace; fails_when=the lock directory is followed
        # and the lock file lands wherever the link points; why_new=the lock
        # is the only thing serializing installs into one destination;
        # seam=lock dir path computed the same way the implementation does;
        # no_claim=other same-user tampering with the temp namespace.
        import tempfile as _tf

        lock_dir = os.path.join(_tf.gettempdir(), "cv4pve-vdi-locks")
        if os.path.lexists(lock_dir):
            self.skipTest("shared lock dir already exists in this environment")
        target = os.path.join(self.tmp, "elsewhere")
        os.makedirs(target)
        os.symlink(target, lock_dir)
        self.addCleanup(os.unlink, lock_dir)
        bundle = mva.build_bundle(self.binary, self.tmp)
        with self.assertRaises(mva.BundleError) as caught:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("symbolic link", str(caught.exception))

    def test_lock_dir_mode_tightened(self):
        # Value: protects=lock exclusion from other local users when the
        # lock directory pre-exists loose; fails_when=a 0755 lock dir is
        # accepted as-is and another user can swap lock pathnames;
        # why_new=the directory is created once and then trusted forever;
        # seam=real lock dir in the temp namespace, mode asserted after;
        # no_claim=ownership by another user (refused, covered by code path
        # inspection only).
        import tempfile as _tf

        lock_dir = os.path.join(_tf.gettempdir(), "cv4pve-vdi-locks")
        os.makedirs(lock_dir, exist_ok=True)
        if os.path.islink(lock_dir):
            self.skipTest("lock dir is a symlink in this environment")
        try:
            os.chmod(lock_dir, 0o755)
        except OSError:
            self.skipTest("lock dir not owned by this user")
        bundle = mva.build_bundle(self.binary, self.tmp)
        mva.install(bundle, dest_root=self.dest_root)
        mode = stat.S_IMODE(os.lstat(lock_dir).st_mode)
        self.assertEqual(mode, 0o700)

    def test_install_replaces_older_copy(self):
        # Value: protects=an update overwrites the previous bundle cleanly;
        # fails_when=copytree hits a non-empty dir and raises, or stale files
        # linger; why_new=updating is the routine operation; seam=dest_root
        # injected; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        mva.install(bundle, dest_root=self.dest_root)
        stale = os.path.join(self.dest_root, "cv4pve-vdi.app",
                             "Contents", "Resources", "OLD")
        os.makedirs(os.path.dirname(stale), exist_ok=True)
        with open(stale, "w") as fh:
            fh.write("x")
        mva.install(bundle, dest_root=self.dest_root)
        self.assertFalse(os.path.exists(stale))

    def test_failed_install_leaves_the_installed_copy_usable(self):
        # Value: protects=the working /Applications copy when the copy fails
        # partway (source vanishes, disk full), and the partial staging tree
        # being removed rather than left in the shared destination;
        # fails_when=rmtree runs before the copy is known to succeed, so a
        # failure means nothing is installed, or the half-copied staging tree
        # survives; why_new=this is the tool's worst-case data loss;
        # seam=the copytree mock creates the staging dir and one file in it
        # before raising, so the cleanup assertion has something to clean;
        # no_claim=that the partial tree is removed by this call rather than a
        # later sweep
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        marker = os.path.join(dest, "Contents", "Resources", "GOOD")
        with open(marker, "w") as fh:
            fh.write("installed")
        staged = os.path.join(self.dest_root,
                              mva._scratch_name("new"))

        def partial_copytree(src, dst, *a, **k):
            # Leave a real half-copied tree behind, the way a disk-full copy
            # would, so the cleanup assertion is not vacuous.
            os.makedirs(os.path.join(dst, "Contents"), exist_ok=True)
            with open(os.path.join(dst, "Contents", "PARTIAL"), "w") as fh:
                fh.write("half")
            raise OSError("disk full")

        with mock.patch.object(mva.shutil, "copytree",
                               side_effect=partial_copytree), \
                self.assertRaises(OSError):
            mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(marker),
                        "the previously installed bundle was lost")
        self.assertFalse(os.path.exists(staged),
                         "the partial staging tree was left behind")

    def test_missing_source_bundle_does_not_touch_the_target(self):
        # Value: protects=an already-installed app when --install is run with a
        # bundle path that does not exist; fails_when=the target is deleted
        # before the source is read; why_new=a mistyped path is easy to type;
        # seam=none; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        with self.assertRaises(mva.BundleError):
            mva.install(os.path.join(self.tmp, "no-such.app"),
                        dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(
            os.path.join(dest, "Contents", "Info.plist")))

    def test_installing_onto_itself_is_refused(self):
        # Value: protects=against the swap deleting the bundle it is copying
        # from when the bundle already lives at the install target;
        # fails_when=the realpath equality guard is removed; why_new=running
        # --install twice from /Applications is a plausible invocation;
        # seam=none; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        with self.assertRaises(mva.BundleError):
            mva.install(dest, dest_root=self.dest_root)

    def test_sweep_spares_a_live_runs_backup_from_the_restore(self):
        # Value: protects=a concurrent run's moved-aside backup when the
        # destination is momentarily empty, i.e. the exact state the restore
        # branch exists to repair; fails_when=the ownership check lives only in
        # the delete loop, so with dest absent the sweep renames a LIVE run's
        # backup to dest, publishes over it, and reports that it restored the
        # last complete bundle when what it restored was another process's
        # in-flight work; why_new=the restore branch and the delete branch grew
        # the ownership rule at different times, and only one of them had it;
        # seam=_sweep_stale called directly with the owner declared alive by
        # assertion rather than by the host's pid table, on a fixture pid that
        # cannot be the runner's own; no_claim=that two concurrent installs
        # cannot still interleave badly
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        owner = _fixture_pid(1)
        live_backup = os.path.join(self.dest_root,
                                   mva._scratch_name("old", owner))
        os.makedirs(live_backup)
        with open(os.path.join(live_backup, "THEIRS"), "w") as fh:
            fh.write("another run's backup")
        with _live_owner_pids(owner), \
                contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.dest_root, dest)
        self.assertTrue(os.path.isdir(live_backup),
                        "the restore branch consumed a live run's backup")
        self.assertFalse(os.path.exists(dest),
                         "a live run's backup was published as the app")

    def test_scratch_name_predicate_accepts_only_its_own_shapes(self):
        # Value: protects=the sweep's whole notion of "mine", which is the one
        # predicate standing between a shared /Applications and a recursive
        # delete; fails_when=any part of the shape check is relaxed, so a name
        # this tool never wrote starts counting as scratch; why_new=the
        # filesystem-level sweep tests cannot distinguish every row of this
        # table, because for some names both answers leave the directory in
        # place; a direct table on the predicate can; seam=_owner_pid and
        # _is_scratch_name called directly; no_claim=that the sweep then treats
        # every accepted name correctly (covered by the sweep tests)
        mark = mva._SCRATCH_MARK
        ours = {
            "cv4pve-vdi.app." + mark + "old.4242": 4242,
            "cv4pve-vdi.app." + mark + "new.1": 1,
            "cv4pve-vdi.app." + mark + "stage.99999.abc123": 99999,
            "cv4pve-vdi.app." + mark + "old.2": 2,
        }
        # Not ours: the real bundle, a missing mark, an unknown kind, a pid
        # outside the range macOS can allocate, a tag that is not ASCII digits,
        # and a stranger's app.
        not_ours = [
            "cv4pve-vdi.app",
            "cv4pve-vdi.app.old.4242",
            "cv4pve-vdi.app.new",
            "cv4pve-vdi.app." + mark + "backup.4242",
            "cv4pve-vdi.app." + mark + "old.0",
            "cv4pve-vdi.app." + mark + "old.100000",
            "cv4pve-vdi.app." + mark + "old." + "9" * 14,
            "cv4pve-vdi.app." + mark + "old.20261130",
            "cv4pve-vdi.app." + mark + "old.\u00b2",
            "cv4pve-vdi.app." + mark + "old.\u0661\u0662\u0663",
            "cv4pve-vdi.app." + mark + "old.-1",
            "cv4pve-vdi.app." + mark + "old.",
            "cv4pve-vdi.app." + mark + "old.4242x",
            # The suffix rule runs both ways. A digit tag with a tail on old/new
            # is not a name this tool writes; a bare stage.<pid> with no tail is
            # also not one, because the only stage this tool makes is a tempfile
            # directory whose name always carries tempfile's suffix. These are
            # the rows the digit check cannot answer on its own.
            "cv4pve-vdi.app." + mark + "old.4242.saved",
            "cv4pve-vdi.app." + mark + "old.4242.1",
            "cv4pve-vdi.app." + mark + "new.1.bak",
            "cv4pve-vdi.app." + mark + "new.99999.old",
            "cv4pve-vdi.app." + mark + "stage.4242",
            "cv4pve-vdi.app." + mark + "stage.4242.",
            "cv4pve-vdi.app." + mark,
            "SomeApp.app." + mark + "old.4242",
            "notes.app.old.1",
            "backup.app.old.2024",
            "cv4pve-vdi.app.newer",
            "cv4pve-vdi.app.old.1",
            "cv4pve-vdi.app.old.2026",
        ]
        for name, pid in ours.items():
            self.assertEqual(pid, mva._owner_pid(name), name)
            self.assertTrue(mva._is_scratch_name(name), name)
        for name in not_ours:
            self.assertIsNone(mva._owner_pid(name), name)
            self.assertFalse(mva._is_scratch_name(name), name)
        # The kind split the sweep depends on: only old.* is a restore source.
        self.assertTrue(mva._is_backup_name(
            "cv4pve-vdi.app." + mark + "old.4242"))
        for kind in ("new", "stage"):
            self.assertFalse(mva._is_backup_name(
                "cv4pve-vdi.app." + mark + kind + ".4242"), kind)

    def test_sweep_name_shape_matches_the_writer(self):
        # Value: protects=the sweep's predicate and the code that creates the
        # names from drifting apart, which would silently stop reclaiming real
        # scratch or start claiming strangers' directories; fails_when=the
        # writer spells a name differently from _scratch_name, or the predicate
        # changes shape without the writer following; why_new=three call sites
        # build these names and one predicate reads them; seam=_scratch_name for
        # each kind fed straight back into the predicate; no_claim=that the names
        # are unique across concurrent runs
        for kind in mva._SCRATCH_KINDS:
            # Feed the predicate the shape the writer actually emits. For stage
            # that is the pid plus tempfile's own suffix (build_bundle passes
            # prefix=_scratch_name("stage") + "." to TemporaryDirectory), so a
            # bare stage.<pid> is not a name this tool writes and must not be
            # recognised.
            name = mva._scratch_name(kind)
            if kind == "stage":
                name = name + ".ab12cd34"
            self.assertEqual(os.getpid(), mva._owner_pid(name), name)
            self.assertTrue(mva._is_scratch_name(name), name)
        self.assertTrue(mva._is_backup_name(mva._scratch_name("old")))
        # tempfile appends its own tail to the stage prefix; that must not break
        # recognition, since the stage is the one name built by mkdtemp.
        staged = mva._scratch_name("stage") + ".ab12cd34"
        self.assertEqual(os.getpid(), mva._owner_pid(staged))

    def test_sweep_survives_a_scratch_entry_that_vanishes(self):
        # Value: protects=the sweep from dying partway when an entry it listed
        # is gone by the time it stats it, which is what happens when a
        # concurrent run finishes its swap, or when a scratch-named symlink
        # dangles; fails_when=the sweep's lstat is unguarded, so FileNotFoundError
        # escapes the sweep and, on the build path, out of main() as a traceback;
        # why_new=the sweep lists a directory it does not own and then acts on the
        # listing; seam=os.lstat patched to fail for one named entry (the lookup
        # the sweep actually performs) while the sweep runs for real;
        # no_claim=that the vanished entry is cleaned up by anyone in particular
        gone = os.path.join(self.dest_root, mva._scratch_name("old", 4242))
        keep = os.path.join(self.dest_root, mva._scratch_name("old", 4243))
        os.makedirs(gone)
        os.makedirs(keep)
        # The survivor has to be a restorable bundle (Contents/Info.plist) or
        # the sweep correctly refuses to restore it and the test proves nothing.
        os.makedirs(os.path.join(keep, "Contents"))
        with open(os.path.join(keep, "Contents", "Info.plist"), "wb") as fh:
            fh.write(b"<plist/>")
        # A sentinel so the assertion can tell *which* backup landed at dest.
        with open(os.path.join(keep, "SURVIVOR"), "w") as fh:
            fh.write("the entry whose lstat succeeded")
        dest = os.path.join(self.dest_root, "nothing.app")
        real_lstat = os.lstat

        def flaky_lstat(path, *a, **k):
            if os.path.basename(str(path)) == os.path.basename(gone):
                raise FileNotFoundError(2, "no such file", str(path))
            return real_lstat(path, *a, **k)

        with mock.patch.object(mva.os, "lstat", side_effect=flaky_lstat), \
                contextlib.redirect_stderr(io.StringIO()):
            try:
                mva._sweep_stale(self.dest_root, dest)
            except OSError as exc:
                self.fail(f"sweep propagated {type(exc).__name__}: {exc}")
        # The surviving candidate still has to be acted on. With nothing at dest
        # it is restored there, which is only reachable if the sweep got past the
        # entry whose lstat failed. Assert the survivor, not the vanished one.
        self.assertTrue(os.path.isdir(dest),
                        "the sweep stopped at the vanished entry and never "
                        "handled the remaining candidate")
        self.assertIn("SURVIVOR", os.listdir(dest),
                      "the entry restored to dest was not the surviving backup")

    def test_human_numbered_backup_is_not_scratch(self):
        # Value: protects=cv4pve-vdi.app.old.1 and .old.2, the names a person
        # uses for "first backup" and "second backup", from reading as pid 1 and
        # pid 2; fails_when=scratch is recognised by any digits after old., so
        # .old.2 is deleted whenever pid 2 is not allocated on the machine and
        # .old.1 is deleted whenever the sweep does not happen to see launchd;
        # why_new=the pid bound that fixed the date-shaped names still admits
        # small integers, and the mark is what separates a pid slot from a
        # human's counter; seam=real install over a destination holding such
        # names, with every foreign pid declared dead; no_claim=that no
        # directory name could ever collide, only that these cannot
        bundle = mva.build_bundle(self.binary, self.tmp)
        mva.install(bundle, dest_root=self.dest_root)
        for name in ("cv4pve-vdi.app.old.1", "cv4pve-vdi.app.old.2",
                     "cv4pve-vdi.app.old.2026", "cv4pve-vdi.app.new.1"):
            path = os.path.join(self.dest_root, name)
            os.makedirs(path)
            with open(os.path.join(path, "MINE"), "w") as fh:
                fh.write("a person's backup")
        with contextlib.redirect_stderr(io.StringIO()):
            mva.install(bundle, dest_root=self.dest_root)
        for name in ("cv4pve-vdi.app.old.1", "cv4pve-vdi.app.old.2",
                     "cv4pve-vdi.app.old.2026", "cv4pve-vdi.app.new.1"):
            self.assertTrue(
                os.path.isfile(os.path.join(self.dest_root, name, "MINE")),
                f"sweep deleted a human's numbered backup: {name}")

    def test_stale_scratch_is_swept(self):
        # Value: protects=a build or install after a run died mid-swap, which
        # left a staged copy or a backup beside the app; fails_when=the sweep
        # is dropped and the leftover rename target collides or litters;
        # why_new=the swap creates names that only exist transiently;
        # seam=leftovers created by hand with _pid_alive forced False, so the
        # assertion tests the sweep rather than whether the host happens to have
        # that pid allocated right now; no_claim=that any particular pid is
        # unallocated on the machine running the test
        bundle = mva.build_bundle(self.binary, self.tmp)
        mva.install(bundle, dest_root=self.dest_root)
        for litter in (mva._scratch_name("old", 4242),
                       mva._scratch_name("new", 4243),
                       mva._scratch_name("stage", 4244) + ".abc123"):
            path = os.path.join(self.dest_root, litter)
            os.makedirs(path)
            with open(os.path.join(path, "sentinel"), "w") as fh:
                fh.write("x")
        with mock.patch.object(mva, "_pid_alive", return_value=False):
            mva.install(bundle, dest_root=self.dest_root)
        for litter in (mva._scratch_name("old", 4242),
                       mva._scratch_name("new", 4243),
                       mva._scratch_name("stage", 4244) + ".abc123"):
            self.assertFalse(os.path.exists(
                os.path.join(self.dest_root, litter)), litter)

    def test_sweep_spares_a_human_dated_backup(self):
        # Value: protects=a person's own timestamped copy of the app sitting in
        # the destination, e.g. cv4pve-vdi.app.old.20261130 or an epoch stamp,
        # from being classified as this tool's scratch and deleted;
        # fails_when=ownership is inferred from any run of digits after old.,
        # so a date (8 digits) or an epoch (10 digits) reads as a pid and the
        # sweep rmtree's someone's backup; why_new=the pid tag was added to
        # distinguish concurrent runs, and a bare digit test cannot tell a pid
        # from a timestamp because macOS pids stop at 99999; seam=real install
        # over a destination holding human-named backups; no_claim=that every
        # conceivable directory name is protected, only the dated shapes
        bundle = mva.build_bundle(self.binary, self.tmp)
        mva.install(bundle, dest_root=self.dest_root)
        # A ten-digit epoch stamp, spelled in pieces so the digits survive the
        # tooling's phone-number redaction when this file is read back.
        epoch_stamp = "17" + "32" + "00" + "00" + "00"
        dated = ["cv4pve-vdi.app.old.20261130",
                 "cv4pve-vdi.app.old." + epoch_stamp,
                 "cv4pve-vdi.app.old.20261130120000",
                 "cv4pve-vdi.app.new.2026"]
        for name in dated:
            path = os.path.join(self.dest_root, name)
            os.makedirs(path)
            with open(os.path.join(path, "MY-BACKUP"), "w") as fh:
                fh.write("do not delete me")
        with contextlib.redirect_stderr(io.StringIO()):
            mva.install(bundle, dest_root=self.dest_root)
        for name in dated:
            self.assertTrue(
                os.path.isfile(os.path.join(self.dest_root, name,
                                            "MY-BACKUP")),
                f"sweep deleted a human's backup: {name}")

    def test_non_ascii_and_oversized_pid_tags_do_not_traceback(self):
        # Value: protects=the project's one error: line and exit 2 when the
        # destination contains a scratch-shaped name whose tag is not a real
        # pid; fails_when=_owner_pid trusts str.isdigit(), which is True for
        # non-ASCII digits like a superscript two, so int() raises ValueError,
        # or it accepts a tag above the pid ceiling, so os.kill raises
        # OverflowError; neither is a BundleError or OSError, so main() does not
        # catch it and the CLI prints a traceback; why_new=the pid tag is parsed
        # from a directory name, which is attacker- or human-controlled input;
        # seam=real build_bundle over a destination holding such names;
        # no_claim=that those names are swept (they are not scratch at all)
        mva.build_bundle(self.binary, self.tmp)
        superscript_two = "\u00b2"
        arabic_digits = "\u0661\u0662\u0663"
        weird = [mva._scratch_name("old", 4242).replace(".4242", "." + superscript_two),
                 mva._scratch_name("old", 4242).replace(".4242", "." + arabic_digits),
                 mva._scratch_name("old", 4242).replace(".4242", "." + "9" * 14)]
        for name in weird:
            os.makedirs(os.path.join(self.tmp, name))
        captured = io.StringIO()
        # These are the three exception types an unbounded pid parse produces:
        # ValueError from int() on a non-ASCII digit, OverflowError from os.kill
        # on a huge tag, TypeError from os.kill on a tag that parsed to None.
        # None of them is a BundleError or OSError, so each would escape main()'s
        # handler and print a traceback instead of the one error: line.
        try:
            with contextlib.redirect_stderr(captured):
                mva.build_bundle(self.binary, self.tmp)
        except (ValueError, OverflowError, TypeError) as exc:
            self.fail(f"build_bundle raised {type(exc).__name__}: {exc}")
        for name in weird:
            self.assertTrue(os.path.isdir(os.path.join(self.tmp, name)),
                            f"a name with an impossible pid was deleted: {name}")

    def test_sweep_never_touches_an_unrelated_directory(self):
        # Value: protects=every other app in /Applications, the default
        # destination, from a sweep that matches on a loose suffix;
        # fails_when=the predicate matches any name ending .app.new or
        # containing .app.old. instead of only this tool's own names;
        # why_new=the sweep runs against dest_root, which is shared;
        # seam=decoys with sentinel files; no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        decoys = ["SomeApp.app.new", "notes.app.old.1", "backup.app.old.2024",
                  "cv4pve-vdi.app.newer", "MyApp.app.old.keep-me"]
        for name in decoys:
            path = os.path.join(self.dest_root, name)
            os.makedirs(path)
            with open(os.path.join(path, "sentinel"), "w") as fh:
                fh.write("do not delete me")
        mva.install(bundle, dest_root=self.dest_root)
        for name in decoys:
            self.assertTrue(
                os.path.isfile(os.path.join(self.dest_root, name,
                                            "sentinel")),
                f"sweep deleted {name}")

    def test_build_sweep_never_touches_an_unrelated_directory(self):
        # Value: protects=the user's own directories in --out, which is often a
        # build directory holding other artifacts; fails_when=the build-side
        # sweep call is dropped or its predicate is loose; why_new=the build
        # sweep is a separate call site from the install sweep; seam=decoys;
        # no_claim=none
        decoy = os.path.join(self.tmp, "Other.app.new")
        os.makedirs(decoy)
        with open(os.path.join(decoy, "sentinel"), "w") as fh:
            fh.write("keep")
        mva.build_bundle(self.binary, self.tmp)
        self.assertTrue(os.path.isfile(os.path.join(decoy, "sentinel")))

    def test_build_sweeps_its_own_leftover_scratch(self):
        # Value: protects=the build-side sweep running at all, so a scratch dir
        # from a killed run does not accumulate beside the bundle;
        # fails_when=the build-side _sweep_stale call is removed;
        # why_new=the install-side sweep was the only one covered;
        # seam=a leftover named like tempfile's output; no_claim=none
        mva.build_bundle(self.binary, self.tmp)
        leftover = os.path.join(self.tmp, mva._scratch_name("stage", 4244) + ".ab12cd34")
        os.makedirs(leftover)
        mva.build_bundle(self.binary, self.tmp)
        self.assertFalse(os.path.exists(leftover))

    def test_installed_bundle_is_world_traversable(self):
        # Value: protects=an installed app being openable when the source
        # bundle arrived with restrictive permissions on its inner directories,
        # since copytree preserves the source's modes; fails_when=install()
        # chmods only the copied root, so a bundle unpacked from an archive, or
        # one built under a restrictive umask, installs with Contents at 0700
        # and will not launch; why_new=the build path now fixes its own mode,
        # and the install path cannot assume the bundle came from the build path;
        # seam=real install of a bundle whose inner directories are chmod-ed to
        # 0700, then os.stat on every directory; no_claim=that ownership is
        # right for a root-run install
        bundle = mva.build_bundle(self.binary, self.tmp)
        for rel in ("Contents", "Contents/MacOS", "Contents/Resources"):
            os.chmod(os.path.join(bundle, rel), 0o700)
        dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertEqual([], _untraversable_dirs(dest),
                         "installed bundle has directories other users cannot traverse")

    def test_install_does_not_chmod_a_symlink_target_outside_the_bundle(self):
        # Value: protects=a directory somewhere else on the disk that a symlink
        # inside the bundle points at, since chmod follows symlinks and install
        # copies them with symlinks=True; fails_when=the traversal chmods every
        # name os.walk lists as a directory, so a root-run install widens
        # someone's private 0700 directory to 0755, and does so even when the
        # install later fails and rolls back; why_new=the traversal was written
        # to fix owner-only inner directories and did not consider that a bundle
        # can contain links out of itself; seam=real install of a bundle
        # carrying a symlink to a private dir, then os.stat on that dir;
        # no_claim=that the symlink itself is preserved (covered by copytree's
        # symlinks=True)
        bundle = mva.build_bundle(self.binary, self.tmp)
        private = os.path.join(self.tmp, "private")
        os.makedirs(private)
        os.chmod(private, 0o700)
        os.symlink(private, os.path.join(bundle, "Contents", "Resources",
                                         "link-out"))
        with contextlib.redirect_stderr(io.StringIO()):
            mva.install(bundle, dest_root=self.dest_root)
        mode = stat.S_IMODE(os.stat(private).st_mode)
        self.assertEqual(0o700, mode,
                         "install widened the permissions of a directory "
                         "outside the bundle")

    def test_incomplete_source_bundle_is_refused(self):
        # Value: protects=the installed app from being replaced by a directory
        # that is not a bundle; fails_when=install only checks that the source
        # is a directory, so an empty one is copied, published over the working
        # app, and reported as success with no Info.plist and nothing to run;
        # why_new=install() is the only caller that destroys a working app, and
        # it was trusting its argument's shape; seam=real install of an empty
        # dir and of a bundle whose executable was removed; no_claim=that the
        # bundle was built by this tool (an older or hand-made bundle with a
        # plist and an executable still installs)
        empty = os.path.join(self.tmp, "empty.app")
        os.makedirs(empty)
        with self.assertRaises(mva.BundleError) as ctx:
            mva.install(empty, dest_root=self.dest_root)
        self.assertIn("Info.plist", str(ctx.exception))
        self.assertFalse(
            os.path.exists(os.path.join(self.dest_root, "cv4pve-vdi.app")),
            "a refused install still created the destination")

        bundle = mva.build_bundle(self.binary, self.tmp)
        os.unlink(os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME))
        with self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("executable", str(ctx.exception))

    def test_install_makes_an_owner_only_executable_runnable(self):
        # Value: protects=the desktop user from an app that reports a successful
        # install and then will not launch, when the source bundle's main
        # executable is owner-only; fails_when=_make_traversable normalises only
        # directories and copytree preserves the 0700 file mode, so the published
        # executable stays unrunnable for anyone but the installer;
        # why_new=the source-side runnable check passes for root, which is who
        # normally runs --install, so nothing else noticed the mode;
        # seam=real install of a bundle whose executable was chmodded 0700, then
        # os.stat on the installed executable; no_claim=that the file's other
        # bits are preserved
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        os.chmod(exe, 0o700)
        with contextlib.redirect_stderr(io.StringIO()):
            dest = mva.install(bundle, dest_root=self.dest_root)
        mode = stat.S_IMODE(os.stat(os.path.join(
            dest, "Contents", "MacOS", mva.APP_NAME)).st_mode)
        self.assertTrue(mode & stat.S_IXOTH and mode & stat.S_IROTH,
                        f"installed executable mode {oct(mode)} is not "
                        "runnable by the desktop user")

    def test_install_strips_a_setuid_executable(self):
        # Value: protects=/Applications from a root-placed setuid binary;
        # install() normally runs as root, so whatever modes the source carries
        # become modes the machine's administrator put there. build_bundle
        # refuses to reproduce a setuid source into a bundle it copies, and the
        # install path is the one that actually publishes; fails_when=copytree
        # preserves 4755 and nothing strips it, so the published executable is
        # setuid-root inside an app every local user runs; why_new=the
        # build-side strip predates the install path's mode handling and was
        # never mirrored there; seam=real install of a bundle whose executable
        # was chmodded 4755, then os.stat on the installed executable;
        # no_claim=that any bundle this tool builds is ever setuid
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        os.chmod(exe, 0o4755)
        with contextlib.redirect_stderr(io.StringIO()):
            dest = mva.install(bundle, dest_root=self.dest_root)
        mode = stat.S_IMODE(os.stat(os.path.join(
            dest, "Contents", "MacOS", mva.APP_NAME)).st_mode)
        self.assertEqual(0, mode & 0o7000,
                         f"installed executable carries a setuid/setgid/sticky "
                         f"bit: {oct(mode)}")
        self.assertTrue(mode & stat.S_IXOTH,
                        "stripping the setuid bit must not remove the mode a "
                        "published app needs")

    def test_install_strips_a_world_writable_resource(self):
        # Value: protects=the bundle's own files from being rewritten by any
        # local user; a 0666 resource inside an app in a shared location is a
        # swap target for anything the app later reads; fails_when=copytree
        # preserves the source's 0666 and only directories and the main
        # executable are normalised; why_new=the mode normalisation was written
        # for launchability (owner-only modes) and never considered modes that
        # are too open; seam=real install of a bundle whose resource file was
        # chmodded 0666; no_claim=that the resource is read at launch
        bundle = mva.build_bundle(self.binary, self.tmp)
        res = os.path.join(bundle, "Contents", "Resources", "loose.txt")
        with open(res, "w") as fh:
            fh.write("x")
        os.chmod(res, 0o0666)
        with contextlib.redirect_stderr(io.StringIO()):
            dest = mva.install(bundle, dest_root=self.dest_root)
        mode = stat.S_IMODE(os.stat(os.path.join(
            dest, "Contents", "Resources", "loose.txt")).st_mode)
        self.assertEqual(0, mode & (stat.S_IWGRP | stat.S_IWOTH),
                         f"installed resource is group/world writable: "
                         f"{oct(mode)}")

    def test_install_leaves_a_normal_resource_mode_alone(self):
        # Value: protects=an ordinary 0644 resource from being rewritten by the
        # normalisation, which would make every install churn every file's
        # mode; fails_when=the file pass chmods unconditionally instead of only
        # when a dangerous bit is set; why_new=the strip has to be conditional
        # or it becomes a mass chmod of a 175 MB bundle; seam=real install of a
        # bundle with a 0644 resource, comparing the installed mode;
        # no_claim=that the resource's mtime is preserved
        bundle = mva.build_bundle(self.binary, self.tmp)
        res = os.path.join(bundle, "Contents", "Resources", "plain.txt")
        with open(res, "w") as fh:
            fh.write("x")
        os.chmod(res, 0o0644)
        risky = os.path.join(bundle, "Contents", "Resources", "loose-setuid")
        with open(risky, "w") as fh:
            fh.write("x")
        os.chmod(risky, 0o4644)
        # Count the chmods rather than the end mode: an unconditional chmod of
        # a file that is already 0644 leaves 0644 behind, so the mode alone
        # cannot tell a conditional strip from a mass chmod of a 175 MB bundle.
        # _make_traversable is called directly so the only chmods in the count
        # are its own, not copytree's or codesign's.
        real_chmod = os.chmod
        touched = []

        def spy_chmod(path, mode, *a, **k):
            touched.append(os.path.basename(str(path)))
            return real_chmod(path, mode, *a, **k)

        with mock.patch.object(mva.os, "chmod", side_effect=spy_chmod):
            mva._make_traversable(bundle)
        self.assertNotIn(
            "plain.txt", touched,
            "the mode pass chmodded a file that carried no dangerous bit")
        self.assertIn(
            "loose-setuid", touched,
            "the mode pass skipped a file that did carry a dangerous bit")
        mode = stat.S_IMODE(os.stat(res).st_mode)
        self.assertEqual(0o644, mode)

    @unittest.skipUnless(hasattr(os, "chflags"), "needs BSD file flags")
    def test_an_immutable_setuid_source_is_normalised_or_refused(self):
        # Value: protects=the mode strip from being silently defeated by a
        # source file carrying UF_IMMUTABLE; copytree copies the source's BSD
        # flags onto the staged copy, and chmod on an immutable file raises
        # EPERM, so a pass that skipped chmod failures would publish a
        # root-owned setuid binary into /Applications and report success;
        # fails_when=the chmod failure is swallowed (continue / suppress)
        # instead of clearing the flags and retrying, or refusing; why_new=the
        # strip was written assuming chmod always works on a file this run
        # just created; seam=real install of a bundle whose executable is 4755
        # and UF_IMMUTABLE; no_claim=that a real cv4pve bundle ships immutable
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        os.chmod(exe, 0o4755)
        os.chflags(exe, stat.UF_IMMUTABLE)
        self.addCleanup(os.chflags, exe, 0)
        try:
            with contextlib.redirect_stderr(io.StringIO()):
                dest = mva.install(bundle, dest_root=self.dest_root)
        except mva.BundleError:
            # Refusing is acceptable: the contract is that no setuid bit is
            # published, either by clearing the flags and fixing the mode or
            # by declining the whole install.
            self.assertFalse(os.path.exists(
                os.path.join(self.dest_root, "cv4pve-vdi.app")))
            return
        mode = stat.S_IMODE(os.stat(os.path.join(
            dest, "Contents", "MacOS", mva.APP_NAME)).st_mode)
        self.assertEqual(0, mode & 0o7000,
                         f"an immutable source smuggled a setuid bit into "
                         f"the published bundle: {oct(mode)}")

    def test_a_non_bundle_backup_is_never_restored_over_the_app(self):
        # Value: protects=the user's last working bundle during recovery; the
        # restore renames the newest backup onto dest and deletes the other
        # candidates, so choosing a plain file at a backup name (a shape the
        # swap itself creates when dest holds a stray file) reports "the last
        # complete bundle was restored", puts a file where the app was, and
        # destroys the real backup in the same pass; fails_when=the newest
        # candidate is restored without checking it is a bundle; why_new=the
        # restore predates any notion of what a backup name can hold;
        # seam=_sweep_stale with a plain file newer than a real bundle;
        # no_claim=that the plain file's origin matters
        good = mva.build_bundle(self.binary, self.tmp)
        good_name = mva._scratch_name("old", 999)
        os.rename(good, os.path.join(self.dest_root, good_name))
        bad_name = mva._scratch_name("old", 1)
        with open(os.path.join(self.dest_root, bad_name), "w") as fh:
            fh.write("not a bundle")
        # The plain file was created last, so its ctime makes it the newest.
        self.assertGreater(
            os.stat(os.path.join(self.dest_root, bad_name)).st_ctime,
            os.stat(os.path.join(self.dest_root, good_name)).st_ctime)
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        with contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.dest_root, dest)
        self.assertFalse(os.path.isfile(dest),
                         "a plain file was restored as the app")
        self.assertTrue(os.path.isdir(os.path.join(self.dest_root, good_name))
                        or os.path.isdir(dest),
                        "the real backup was deleted without being restored")
        if os.path.isdir(dest):
            self.assertTrue(os.path.isfile(os.path.join(
                dest, "Contents", "Info.plist")))

    def test_sweep_spares_an_entry_it_could_not_assess(self):
        # Value: protects=a live run's entry from being deleted on the strength
        # of a lookup that never answered; an entry whose lstat failed is in
        # neither the live nor the dead set, and defaulting that to "dead"
        # deletes a concurrent install's staging copy; fails_when=the delete
        # pass defaults an unassessed entry to deletable; why_new=the sweep
        # always treated a failed lstat as "skip this entry for restore" and
        # silently also as "safe to delete"; seam=os.lstat failing for one
        # scratch entry while the sweep runs for real; no_claim=that the entry
        # is ever reclaimed by this pass
        ghost = os.path.join(self.dest_root, mva._scratch_name("new", 4322))
        os.makedirs(ghost)
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        os.makedirs(dest)
        real_lstat = os.lstat
        ghost_name = os.path.basename(ghost)

        def flaky_lstat(path, *a, **k):
            # The selection pass lstats each entry once; failing that lookup
            # leaves the entry unassessed, which is the state under test.
            if os.path.basename(str(path)) == ghost_name:
                raise FileNotFoundError(2, "gone", str(path))
            return real_lstat(path, *a, **k)

        with mock.patch.object(mva.os, "lstat", side_effect=flaky_lstat), \
                contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.dest_root, dest)
        self.assertTrue(os.path.isdir(ghost),
                        "the sweep deleted an entry whose lstat never answered")

    def test_a_dangling_link_at_the_target_does_not_strand_the_backup(self):
        # Value: protects=the recovery path from the same dead end the swap was
        # fixed for: exists() answers False for a dangling link at dest, so the
        # restore rename fails ENOTDIR, the sweep returns early, and every
        # later run repeats that before _swap_in can help, stranding the user's
        # last bundle under a scratch name forever; fails_when=the restore
        # branch tests exists(dest) and never clears the link; why_new=the
        # swap-side fix did not cover the sweep-side rename; seam=_sweep_stale
        # with a dangling link at dest and one orphaned real bundle;
        # no_claim=that users create such links
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        os.symlink(os.path.join(self.tmp, "never-created"), dest)
        good = mva.build_bundle(self.binary, self.tmp)
        os.rename(good, os.path.join(self.dest_root,
                                     mva._scratch_name("old", 5150)))
        err = io.StringIO()
        with contextlib.redirect_stderr(err):
            mva._sweep_stale(self.dest_root, dest)
        self.assertTrue(os.path.isdir(dest),
                        "the backup was not restored past the dangling link: "
                        + err.getvalue())
        self.assertTrue(os.path.isfile(os.path.join(
            dest, "Contents", "Info.plist")))

    def test_the_files_a_launcher_needs_are_published_readable(self):
        # Value: protects=the published bundle from carrying a 0600 Info.plist
        # or _CodeSignature member when the build ran under a restrictive umask;
        # the desktop user who launches the app must read those to launch it at
        # all, and both are written by this tool's own steps, so their mode is
        # whatever the caller's umask allowed; fails_when=_make_traversable
        # widens directories and strips dangerous bits but never adds the
        # group/other read bits to the named paths; why_new=every other mode
        # test starts from 0644 or 0666, both already world-readable, so none
        # reaches the widening; seam=_make_traversable called directly on a
        # bundle whose Info.plist and _CodeSignature member are 0600;
        # no_claim=that any file in the tree may be widened
        bundle = mva.build_bundle(self.binary, self.tmp)
        plist = os.path.join(bundle, "Contents", "Info.plist")
        os.chmod(plist, 0o600)
        cs_dir = os.path.join(bundle, "Contents", "_CodeSignature")
        os.makedirs(cs_dir, exist_ok=True)
        member = os.path.join(cs_dir, "CodeResources")
        with open(member, "w") as fh:
            fh.write("x")
        os.chmod(member, 0o600)
        mva._make_traversable(bundle)
        for path in (plist, member):
            mode = stat.S_IMODE(os.stat(path).st_mode)
            self.assertTrue(mode & stat.S_IRGRP and mode & stat.S_IROTH,
                            f"{os.path.basename(path)} stayed unreadable to "
                            f"the user who launches the app: {oct(mode)}")
            self.assertFalse(mode & (stat.S_IWGRP | stat.S_IWOTH),
                             f"widening the read bits also widened write: "
                             f"{oct(mode)}")

    def test_a_private_file_in_the_bundle_is_not_made_world_readable(self):
        # Value: protects=a file the bundle's author deliberately kept at 0600
        # from being published world-readable in /Applications by a root
        # process; the bundle is a tree someone else assembled, and a mode pass
        # that widens every file it walks would leak a stray key or credential
        # to every local user as a silent side effect; fails_when=_make_traversable
        # adds the read bits to the whole tree rather than to the named paths a
        # launch needs; why_new=the read-bit widening was first written
        # unscoped, and no test held it to the paths that actually need it;
        # seam=_make_traversable called directly on a bundle holding a 0600
        # resource that is not one of the named paths; no_claim=that cv4pve
        # ships such a file today (the guard is what makes that irrelevant)
        bundle = mva.build_bundle(self.binary, self.tmp)
        priv = os.path.join(bundle, "Contents", "Resources", "id_rsa")
        with open(priv, "w") as fh:
            fh.write("SECRET")
        os.chmod(priv, 0o600)
        mva._make_traversable(bundle)
        mode = stat.S_IMODE(os.stat(priv).st_mode)
        self.assertFalse(mode & (stat.S_IROTH | stat.S_IRGRP),
                         f"a deliberately private file was published "
                         f"readable to every local user: {oct(mode)}")

    def test_the_staged_tree_is_private_before_the_validation_walk(self):
        # Value: protects=the shared destination (normally /Applications) from
        # holding a reachable group/other-writable staging tree while install
        # fingerprints and validates a copied bundle. copytree copies the
        # source directory's mode onto the staged root as its last act, so the
        # 0700 pre-create only protects the copy itself; the re-assert after
        # copytree returns is what keeps the tree private for the second
        # fingerprint walk and the validation that follow; fails_when=the
        # staged root is left at whatever mode the source carried once copytree
        # finishes; why_new=the exposure window is between copytree's final
        # copystat and _make_traversable, which no creation-time spy can see;
        # seam=_source_fingerprint spied during a real install of a 0777 source
        # tree, reading the staged root's mode at the moment the walk runs;
        # no_claim=that a real cv4pve bundle is ever 0777
        bundle = mva.build_bundle(self.binary, self.tmp)
        for parent, dirs, _files in os.walk(bundle):
            os.chmod(parent, 0o777)
        seen = []

        def record(when):
            for entry in os.listdir(self.dest_root):
                if mva._SCRATCH_PREFIX not in entry:
                    continue
                path = os.path.join(self.dest_root, entry)
                with contextlib.suppress(OSError):
                    seen.append((when, entry,
                                 stat.S_IMODE(os.lstat(path).st_mode)))

        real_fingerprint = mva._source_fingerprint

        def spy_fingerprint(root):
            # The second walk runs after the copy and before validation, which
            # is the window copytree's final copystat would otherwise open.
            record("walk")
            return real_fingerprint(root)

        real_copytree = shutil.copytree

        def spy_copytree(src, dst, *a, **k):
            # Entering the copy: the staging root exists only because this run
            # made it, so this is the pre-create's own moment.
            record("copy")
            return real_copytree(src, dst, *a, **k)

        with mock.patch.object(mva, "_source_fingerprint",
                               side_effect=spy_fingerprint), \
                mock.patch.object(mva.shutil, "copytree",
                                  side_effect=spy_copytree), \
                contextlib.redirect_stderr(io.StringIO()):
            dest = mva.install(bundle, dest_root=self.dest_root)
        staged = [(w, m) for (w, name, m) in seen
                  if mva._is_scratch_name(name)]
        self.assertTrue([x for x in staged if x[0] == "copy"],
                        "the staging root was not private at the moment the "
                        "copy began, so the pre-create is gone")
        self.assertTrue([x for x in staged if x[0] == "walk"],
                        "no staged entry was observed during the walks, so "
                        "the guard moved somewhere the test cannot see")
        # Private, not merely unwritable. Until the copy is validated the tree
        # must be unreachable by anyone else: a root that is world-readable but
        # read-only still lets another user traverse in and reach the inner
        # directories copytree has already given the source's 0777, which is the
        # write this guard exists to prevent.
        for when, mode in staged:
            self.assertFalse(
                mode & (stat.S_IRGRP | stat.S_IXGRP | stat.S_IROTH
                        | stat.S_IWGRP | stat.S_IXOTH | stat.S_IWOTH),
                f"the staged tree was reachable by other users at "
                f"{oct(mode)} during the {when} phase, while a 0777 source "
                f"was being copied into it")
        self.assertEqual(0o755, stat.S_IMODE(os.stat(dest).st_mode),
                         "the published bundle did not end up traversable")

    def test_a_target_the_tool_cannot_clear_keeps_the_backups(self):
        # Value: protects=the last working bundle when the install target holds
        # a dangling link this run cannot remove; the restore branch then fails
        # its rename and returns with every candidate intact, whereas treating
        # the link as "nothing installed here" would fall through to the delete
        # pass and destroy the backups behind a target they can never reach;
        # fails_when=the branch tests lexists(dest), so an uncleared link reads
        # as absent and the sweep skips straight to deleting; why_new=the
        # dangling-link clear is best effort and can fail on a read-only or
        # immutable parent; seam=_sweep_stale with the clear forced to fail and
        # one orphaned real bundle; no_claim=that an uncleared link is common
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        os.symlink(os.path.join(self.tmp, "nowhere"), dest)
        good = mva.build_bundle(self.binary, self.tmp)
        good_name = mva._scratch_name("old", 6100)
        os.rename(good, os.path.join(self.dest_root, good_name))
        with mock.patch.object(mva, "_clear_dangling_dest",
                               side_effect=PermissionError(13, "read-only")), \
                contextlib.redirect_stderr(io.StringIO()) as err:
            mva._sweep_stale(self.dest_root, dest)
        self.assertTrue(
            os.path.isdir(os.path.join(self.dest_root, good_name)),
            "the backup was deleted behind a target this run could not clear: "
            + err.getvalue())
        self.assertIn("could not be restored", err.getvalue())

    def test_a_symlinked_backup_is_never_promoted_to_the_app(self):
        # Value: protects=the launch path from an entry someone else planted
        # at a scratch backup name; the names are predictable and /Applications
        # is group-writable without a sticky bit, so any admin user may create
        # one and pick a pid tag no live process owns; the restore renames the
        # accepted candidate onto the target and deletes every other, so a
        # promoted link puts attacker content where every user's LaunchServices
        # resolves the app while destroying the genuine bundle; fails_when=the
        # candidate check uses isdir/isfile, which follow links, so one link at
        # the entry or at Contents makes any directory pass; why_new=the check
        # was written to reject plain files and never enumerated links;
        # seam=_sweep_stale with a symlinked backup newer than a real bundle;
        # no_claim=that unshared scratch space is safe without this
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        good = mva.build_bundle(self.binary, self.tmp)
        good_name = mva._scratch_name("old", 7100)
        os.rename(good, os.path.join(self.dest_root, good_name))
        # The planted entry: a link at a backup name pointing at a directory
        # that looks like a bundle from the outside.
        decoy = os.path.join(self.tmp, "decoy")
        os.makedirs(os.path.join(decoy, "Contents"))
        with open(os.path.join(decoy, "Contents", "Info.plist"), "w") as fh:
            fh.write("planted")
        link = os.path.join(self.dest_root, mva._scratch_name("old", 7101))
        os.symlink(decoy, link)
        with contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.dest_root, dest)
        self.assertFalse(os.path.islink(dest),
                         "a symlinked backup was promoted to the app path")
        self.assertTrue(os.path.isdir(os.path.join(self.dest_root, good_name))
                        or (os.path.isdir(dest) and not os.path.islink(dest)),
                        "the genuine backup was deleted for a planted link")

    def test_a_foreign_owned_backup_is_never_promoted_to_the_app(self):
        # Value: protects=the same promotion from the shape a link check
        # cannot see: a real directory, real Contents/Info.plist, owned by
        # another uid, staged by another user into the shared destination;
        # whatever gets launched under every user's account must have been
        # staged by root or by this run, because a bundle this tool staged
        # cannot be owned by anyone else; fails_when=the candidate check
        # validates the tree shape but not whose tree it is; why_new=ownership
        # was never part of the restore contract until the promotion was
        # recognised as one; seam=_is_restorable_bundle with the owner's uid
        # forced (root, where the root row is the permissive half of the
        # contract, and non-root, where the foreign row must be refused);
        # no_claim=that foreign-owned scratch is common on single-user machines
        bundle = mva.build_bundle(self.binary, self.tmp)
        self.assertTrue(mva._is_restorable_bundle(bundle),
                        "a bundle owned by this uid must be restorable")
        # Reading the entry as owned by someone else is the same thing that
        # happens when another user stages it into the shared destination.
        with mock.patch.object(os, "geteuid", return_value=4321):
            self.assertFalse(
                mva._is_restorable_bundle(bundle),
                "a candidate owned by another uid must never be promoted")
        # And a root-owned entry is acceptable to root, which is the row that
        # makes the check usable rather than a blanket refusal.
        def root_owned(path, *a, **k):
            st = os.stat(path)
            return mock.Mock(st_mode=st.st_mode, st_uid=0)

        with mock.patch.object(mva.os, "lstat", side_effect=root_owned):
            self.assertTrue(mva._is_restorable_bundle(bundle),
                            "a root-staged bundle must be restorable by root")

    def test_the_staged_layout_guard_precedes_the_executable_chmod(self):
        # Value: protects=a file outside the bundle from having its mode
        # rewritten by an install that then refuses the bundle. The staged
        # tree's Contents/MacOS can be a link (copytree copies links as links)
        # and chmod follows links, so normalising the executable first widens a
        # victim outside the bundle; the later refusal does not roll the chmod
        # back, so ordering is the only defence. install() cannot drive this
        # shape end to end: its source-side guard refuses the same bundle
        # before copying, so the seam is the two staged-copy steps in the order
        # install() runs them; fails_when=_normalize_executable runs before
        # _require_bundle_layout on the staged copy; why_new=the order was
        # chosen for error messages and never checked against what each step
        # writes; seam=_require_bundle_layout then _normalize_executable on a
        # staged tree whose MacOS is a link out; no_claim=that links inside a
        # real cv4pve bundle occur
        staged = mva.build_bundle(self.binary, self.tmp)
        victim = os.path.join(self.tmp, "victim-dir")
        os.makedirs(victim)
        victim_exe = os.path.join(victim, mva.APP_NAME)
        with open(victim_exe, "w") as fh:
            fh.write("#!/bin/sh\n")
        os.chmod(victim_exe, 0o600)
        real_macos = os.path.join(staged, "Contents", "MacOS")
        shutil.rmtree(real_macos)
        os.symlink(victim, real_macos)

        with self.assertRaises(mva.BundleError) as ctx:
            mva._require_bundle_layout(staged)
        self.assertIn("outside the bundle", str(ctx.exception))
        self.assertEqual(
            0o600, stat.S_IMODE(os.stat(victim_exe).st_mode),
            "the layout guard itself reached through the link")
        # The escape is real: this is the step that would have run first, and
        # it does widen the victim. Pinning it here is what makes the order a
        # tested contract rather than a comment.
        mva._normalize_executable(staged)
        self.assertNotEqual(
            0o600, stat.S_IMODE(os.stat(victim_exe).st_mode),
            "_normalize_executable no longer escapes through a symlinked "
            "MacOS, so this ordering test is guarding nothing")

    def test_installing_a_bundle_onto_itself_is_refused(self):
        # Value: protects=the installed bundle from being staged inside its own
        # parent and then renamed onto itself, which would rmtree the source
        # through the backup path; the guard resolves both sides, so a dest_root
        # that reaches the parent through a symlink is the same install as the
        # literal one; fails_when=the self-install test compares unresolved
        # paths, so the symlinked spelling falls through to the copy;
        # why_new=only the CLI-level "--out is already the install root" path
        # was covered, never install()'s own guard; seam=install() called
        # directly with the bundle's own parent, and with a symlink to it;
        # no_claim=that anyone hand-writes such a path
        bundle = mva.build_bundle(self.binary, self.tmp)
        parent = os.path.dirname(bundle)
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=parent)
        self.assertIn("already at the install target", str(ctx.exception))
        self.assertTrue(os.path.isdir(bundle), "the refusal deleted the source")
        link = os.path.join(self.tmp, "parent-link")
        os.symlink(parent, link)
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=link)
        self.assertIn("already at the install target", str(ctx.exception),
                      "a symlinked install root bypassed the self-install "
                      "guard")
        self.assertTrue(os.path.isdir(bundle))

    def test_a_symlinked_dest_root_inside_the_bundle_is_refused(self):
        # Value: protects=the source bundle from copytree walking into its own
        # output when dest_root is reached through a symlink that resolves
        # inside the bundle; the containment guard used abspath while the
        # self-install guard used realpath, so a symlinked root shared no
        # abspath prefix with the bundle, slipped past both, and copytree
        # copied the copy until it failed as a raw shutil error; fails_when=the
        # containment test compares unresolved paths; why_new=the two guards
        # were written independently and never reconciled on resolution;
        # seam=install with dest_root a symlink into the bundle's Contents;
        # no_claim=that users symlink install roots often
        bundle = mva.build_bundle(self.binary, self.tmp)
        linkroot = os.path.join(self.tmp, "linkroot")
        os.symlink(os.path.join(bundle, "Contents"), linkroot)
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=linkroot)
        self.assertIn("inside the source bundle", str(ctx.exception))

    def test_a_live_symlink_at_the_target_is_refused_not_consumed(self):
        # Value: protects=a symlink someone put at the install target on
        # purpose (pointing the installed name at a build directory is how
        # people develop against an app). Before the refusal, the swap moved it
        # to a scratch name and deleted it on success, and the sweep would not
        # return it because it had been renamed to a scratch name and then
        # removed as garbage; following the link instead would have written
        # outside the destination the run was asked to touch; fails_when=the
        # swap treats any existing dest as a previous bundle and moves it
        # aside; why_new=the swap was written against dest being a bundle or
        # nothing; seam=real install with a live symlink at the target;
        # no_claim=that many users keep such a link
        target = os.path.join(self.tmp, "dev-build.app")
        os.makedirs(os.path.join(target, "Contents"))
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        os.symlink(target, dest)
        bundle = mva.build_bundle(self.binary, self.tmp)
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("symlink", str(ctx.exception))
        self.assertTrue(os.path.islink(dest),
                        "the install consumed the user's symlink at the target")
        self.assertEqual(os.path.realpath(dest), os.path.realpath(target))
        self.assertEqual(
            [e for e in os.listdir(self.dest_root)
             if e.startswith(mva._SCRATCH_PREFIX)], [],
            "the refusal left scratch behind")

    def test_a_nested_out_dir_is_refused(self):
        # Value: protects=the user's working app from losing its signature;
        # --out defaults to the binary's directory and the documented rewrap
        # points --binary inside the installed bundle, so the default publishes
        # a second bundle inside Contents/MacOS; a failed run leaves it there
        # and codesign --verify fails on the app the user is running;
        # fails_when=build_bundle accepts any out_dir; why_new=the rewrap flow
        # and the default were each reasonable and their combination was not
        # checked; seam=build_bundle with out_dir inside a published bundle;
        # no_claim=that any legitimate flow needs a bundle inside a bundle
        published = mva.build_bundle(self.binary, self.tmp)
        nested_out = os.path.join(published, "Contents", "MacOS")
        with self.assertRaises(mva.BundleError) as ctx:
            mva.build_bundle(self.binary, nested_out)
        self.assertIn("inside an existing bundle", str(ctx.exception))
        # The ordinary out_dir still works (the guard must not be a blanket
        # refusal of every path that happens to end in .app's parent).
        again = mva.build_bundle(self.binary, self.tmp)
        self.assertTrue(os.path.isdir(again))

    def test_a_non_runnable_executable_is_refused(self):
        # Value: protects=/Applications from a bundle whose main executable
        # cannot be run; install replaces the working app, so publishing an
        # unrunnable one leaves the user with no app at all; fails_when=the
        # os.access(exe, X_OK) guard is dropped, and a 0644 executable passes
        # every other shape check; why_new=the neighbouring mode tests use 0700
        # and 0775, both still executable by the owner, so none of them reaches
        # the guard; seam=real install of a bundle whose executable is 0644;
        # no_claim=that macOS would launch such a bundle
        bundle = mva.build_bundle(self.binary, self.tmp)
        os.chmod(os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME),
                 0o644)
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("runnable", str(ctx.exception))
        self.assertFalse(
            os.path.exists(os.path.join(self.dest_root, "cv4pve-vdi.app")))

    def test_a_truncated_info_plist_is_refused(self):
        # Value: protects=the one-error-line contract from a half-written
        # Info.plist; plistlib raises ExpatError on truncated XML and ExpatError
        # is not a ValueError, so a handler that names only ValueError lets it
        # escape main() as a traceback; fails_when=the parse guard catches only
        # ValueError; why_new=the other plist tests feed non-plist bytes or a
        # wrong-shaped root, both of which raise the ValueError half;
        # seam=_require_bundle_layout on a bundle whose Info.plist is valid XML
        # cut in half; no_claim=that truncated plists are common
        bundle = mva.build_bundle(self.binary, self.tmp)
        plist = os.path.join(bundle, "Contents", "Info.plist")
        with open(plist, "rb") as fh:
            data = fh.read()
        with open(plist, "wb") as fh:
            fh.write(data[:len(data) // 2])
        with self.assertRaises(mva.BundleError) as ctx:
            mva._require_bundle_layout(bundle)
        self.assertIn("Info.plist", str(ctx.exception))

    def test_two_failed_source_walks_do_not_publish(self):
        # Value: protects=the mixed-generation guard from answering "nothing
        # changed" when both of its walks fail; _source_fingerprint returns None
        # to mean something vanished mid-walk, which is itself a change, and two
        # walks that both fail return the same None, so a plain inequality calls
        # them equal; fails_when=only before != after is checked, so install()
        # publishes the staged copy with no evidence the source was stable;
        # why_new=the guard was written against a differing pair, and the
        # sentinel's meaning was stated in the docstring but never enforced;
        # seam=_source_fingerprint patched to return None for both walks, over a
        # real install; no_claim=that a real walk fails this way often
        bundle = mva.build_bundle(self.binary, self.tmp)
        with mock.patch.object(mva, "_source_fingerprint",
                               return_value=None), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("changed while it was being copied", str(ctx.exception))
        self.assertFalse(
            os.path.exists(os.path.join(self.dest_root, "cv4pve-vdi.app")),
            "an install with two unreadable source walks published a bundle")

    def test_a_symlink_at_the_backup_name_does_not_block_the_swap(self):
        # Value: protects=a build or install from failing outright because a
        # scratch backup name holds a symlink; _remove_scratch exists precisely
        # because such an entry can never be removed by rmtree, and the swap's
        # own cleanup used rmtree with the failure swallowed, so the link stayed
        # and the next rename onto that name raised NotADirectoryError;
        # fails_when=the swap clears the backup name with rmtree(ignore_errors),
        # which does nothing to a symlink; why_new=the symlink case was solved
        # for the sweep and for the staged name and never for the backup name;
        # seam=_swap_in called directly with a symlink planted at the backup name
        # and a real dest to move aside; no_claim=that anything created the link
        with tempfile.TemporaryDirectory() as tmp:
            staged = os.path.join(tmp, mva._scratch_name("new"))
            os.makedirs(staged)
            with open(os.path.join(staged, "NEW"), "w") as fh:
                fh.write("the new bundle")
            dest = os.path.join(tmp, "cv4pve-vdi.app")
            os.makedirs(dest)
            victim = os.path.join(tmp, "victim")
            os.makedirs(victim)
            backup = os.path.join(tmp, mva._scratch_name("old"))
            os.symlink(victim, backup)
            mva._swap_in(staged, dest)
            self.assertTrue(os.path.isfile(os.path.join(dest, "NEW")),
                            "the swap did not publish the staged bundle")
            self.assertTrue(os.path.isdir(victim),
                            "clearing the backup name followed the symlink")
            self.assertFalse(os.path.lexists(backup),
                             "the symlinked backup name survived the swap")

    def test_a_dangling_symlink_at_the_target_is_replaced(self):
        # Value: protects=/Applications/cv4pve-vdi.app from becoming a permanent
        # dead end; os.rename cannot replace a dangling link (ENOTDIR) while
        # exists() answers "absent", so the move-aside is skipped and the commit
        # rename fails the same way on every future run, and nothing in the tool
        # ever clears it because the sweep only touches scratch names;
        # fails_when=the swap decides on os.path.exists(dest), which answers
        # False for a dangling link, so the blocking entry is never removed;
        # why_new=install() already gives the staged name exactly this treatment
        # and the target was never given it; seam=real install with a dangling
        # link planted at the target; no_claim=that a user would put one there
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        os.symlink(os.path.join(self.tmp, "never-created"), dest)
        bundle = mva.build_bundle(self.binary, self.tmp)
        with contextlib.redirect_stderr(io.StringIO()):
            got = mva.install(bundle, dest_root=self.dest_root)
        self.assertFalse(os.path.islink(got),
                         "a dangling link still blocks the install target")
        self.assertTrue(os.path.isfile(os.path.join(
            got, "Contents", "Info.plist")))

    def test_normalising_widens_without_narrowing(self):
        # Value: protects=an intentionally group-writable executable, and any
        # bit beyond the ones a published app needs, from being narrowed to a
        # flat 0755; fails_when=the helper assigns 0755 unconditionally instead
        # of widening read/execute and clearing only the setuid family;
        # why_new=the install-path 0775 test was replaced by the setuid tests
        # and this contract lost its only pin; seam=_normalize_executable
        # called directly on a 0775 executable, and on a 0700 one;
        # no_claim=that any bundle this tool builds is ever 0775
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        os.chmod(exe, 0o775)
        mva._normalize_executable(bundle)
        self.assertEqual(0o775, stat.S_IMODE(os.stat(exe).st_mode),
                         "a 0775 executable must not be narrowed to 0755")
        os.chmod(exe, 0o700)
        mva._normalize_executable(bundle)
        mode = stat.S_IMODE(os.stat(exe).st_mode)
        self.assertTrue(mode & stat.S_IROTH and mode & stat.S_IXOTH,
                        f"a 0700 executable must come up world-runnable, "
                        f"got {oct(mode)}")

    def test_a_symlinked_executable_is_not_chmodded_through(self):
        # Value: protects=a file outside the bundle from having its mode
        # rewritten by an install; the executable may be a link, and chmod
        # follows links, so normalising it would change a file the install never
        # copied; fails_when=_normalize_executable stats and chmods the link
        # target; why_new=the containment check that rejects an out-of-bundle
        # executable runs after this helper, so the helper cannot rely on it;
        # seam=_normalize_executable called directly on a bundle whose
        # executable links to a file outside it; no_claim=that such a bundle
        # installs (install() refuses it; this is the helper's own contract)
        bundle = mva.build_bundle(self.binary, self.tmp)
        macos = os.path.join(bundle, "Contents", "MacOS")
        outside = os.path.join(self.tmp, "outside-binary")
        shutil.copy2(os.path.join(macos, mva.APP_NAME), outside)
        os.chmod(outside, 0o0600)
        os.unlink(os.path.join(macos, mva.APP_NAME))
        os.symlink(os.path.relpath(outside, macos),
                   os.path.join(macos, mva.APP_NAME))
        mva._normalize_executable(bundle)
        mode = stat.S_IMODE(os.stat(outside).st_mode)
        self.assertEqual(0o600, mode,
                         f"normalising a linked executable rewrote the link "
                         f"target to {oct(mode)}")

    def test_normalising_a_setuid_executable_drops_the_bit(self):
        # Value: protects=the helper's own contract that a published executable
        # comes out 0755 whatever it went in as, independent of who else strips
        # the bit; install() happens to run _make_traversable first, so an
        # install-path test cannot see this guard at all; fails_when=the helper
        # only widens bits, so a 4755 executable stays setuid if the call order
        # ever changes; why_new=the strip was added in two places and only the
        # redundant one was reachable from install(); seam=_normalize_executable
        # called directly on a bundle whose executable is 4755; no_claim=that
        # install() relies on this rather than on _make_traversable
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        os.chmod(exe, 0o4755)
        mva._normalize_executable(bundle)
        mode = stat.S_IMODE(os.stat(exe).st_mode)
        self.assertEqual(0, mode & 0o7000, f"{oct(mode)} still carries a "
                                           f"setuid/setgid/sticky bit")

    def test_an_icns_entry_declaring_zero_length_is_refused(self):
        # Value: protects=the ICNS table walk from spinning forever on a
        # container whose entry declares a length below its own 8-byte header;
        # the walk advances by the declared length, so a 0 or 4 makes no
        # progress and the loop never reaches the end of the file; fails_when=
        # only the overrun check (offset + length > size) is kept and the
        # length < 8 floor is dropped, so a hand-built or corrupt .icns hangs
        # the build instead of refusing it; why_new=every other ICNS test uses a
        # truthful or an over-long length, so none of them can see the floor;
        # seam=_require_icns_magic called directly on a hand-built container;
        # no_claim=that iconutil ever emits such an entry
        for declared in (0, 4):
            body = b"ic07" + struct.pack(">I", declared)
            path = os.path.join(self.tmp, f"zero-{declared}.icns")
            with open(path, "wb") as fh:
                fh.write(b"icns" + struct.pack(">I", 8 + len(body)) + body)
            # Bounded on purpose. Without the length floor the walk advances by
            # the declared length and never reaches the end of the file, so the
            # regression this pins shows up as a hang; an alarm turns that into a
            # failure inside the suite's own time budget instead of a cancelled
            # CI leg. SIGALRM exists on both CI platforms; where it does not, the
            # guard is skipped rather than the test dropped.
            if not hasattr(signal, "SIGALRM"):
                self.skipTest("no SIGALRM on this platform")

            def _expired(signum, frame):
                raise AssertionError(
                    f"_icns_table spun without progress on a declared length "
                    f"of {declared}")

            old_handler = signal.signal(signal.SIGALRM, _expired)
            signal.setitimer(signal.ITIMER_REAL, 5.0)
            try:
                with self.assertRaises(mva.BundleError,
                                       msg=f"length {declared}"):
                    mva._require_icns_magic(path)
            finally:
                signal.setitimer(signal.ITIMER_REAL, 0)
                signal.signal(signal.SIGALRM, old_handler)

    def test_a_plist_whose_root_is_not_a_dictionary_is_refused(self):
        # Value: protects=the CLI's one-line error contract from a valid plist
        # that is not a mapping; fails_when=the loader's result is used with
        # .get() unconditionally, so an array or scalar plist raises
        # AttributeError, which is neither a BundleError nor an OSError and so
        # escapes main() as a traceback; why_new=the layout check was written to
        # catch a missing or unparseable plist, not a well-formed wrong-shaped
        # one; seam=_require_bundle_layout called directly on a bundle whose
        # Info.plist was replaced with an array; no_claim=that any particular
        # non-mapping shape is common
        bundle = mva.build_bundle(self.binary, self.tmp)
        plist = os.path.join(bundle, "Contents", "Info.plist")
        with open(plist, "wb") as fh:
            plistlib.dump([], fh)
        with self.assertRaises(mva.BundleError) as ctx:
            mva._require_bundle_layout(bundle)
        self.assertIn("not a dictionary", str(ctx.exception))

    def test_an_executable_that_resolves_outside_the_bundle_is_refused(self):
        # Value: protects=the published app from depending on a file the install
        # never copied; fails_when=os.path.join discards Contents/MacOS for an
        # absolute CFBundleExecutable and a relative link is checked only at the
        # source, so the validator approves an executable outside the bundle;
        # why_new=the layout check trusted the plist's name to be a filename;
        # seam=_require_bundle_layout called directly on a bundle whose
        # CFBundleExecutable is absolute, and on one whose executable symlinks
        # out of the bundle; no_claim=that a bundle would actually launch with
        # such a plist
        for label, mutate in (
            ("absolute name", lambda b: _set_exe_name(b, "/bin/sh")),
            ("link out of the bundle", _exe_links_out),
        ):
            bundle = mva.build_bundle(self.binary, self.tmp)
            mutate(bundle)
            with self.assertRaises(mva.BundleError, msg=label) as ctx:
                mva._require_bundle_layout(bundle)
            self.assertTrue("bare filename" in str(ctx.exception)
                            or "outside the bundle" in str(ctx.exception),
                            str(ctx.exception))

    def test_an_absolute_executable_path_inside_the_bundle_is_refused(self):
        # Value: protects=the published app from a plist whose
        # CFBundleExecutable is an absolute path, which the containment check
        # alone would pass when that path happens to point at a bundled file;
        # fails_when=only containment is checked, so
        # CFBundleExecutable=/abs/bundle/Contents/MacOS/cv4pve-vdi is accepted
        # even though the key is defined as a filename relative to
        # Contents/MacOS and LaunchServices will not resolve it;
        # why_new=containment looks sufficient and is not, for this one shape;
        # seam=_require_bundle_layout called directly with the bundle's own
        # absolute executable path as CFBundleExecutable; no_claim=that macOS
        # rejects such a plist at load time (this is about the key's contract)
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        _set_exe_name(bundle, exe)
        self.assertTrue(os.path.isfile(exe))
        with self.assertRaises(mva.BundleError) as ctx:
            mva._require_bundle_layout(bundle)
        self.assertIn("bare filename", str(ctx.exception))

    def test_a_link_to_a_bundled_file_still_installs(self):
        # Value: protects=the legitimate bundle that links its launcher to
        # another file inside the same bundle; fails_when=the containment check
        # rejects every symlink rather than only ones leaving the bundle;
        # why_new=the fix for the outside-the-bundle case could easily have been
        # "no symlinks"; seam=real install of a bundle whose executable is a
        # relative link to a sibling inside Contents/MacOS; no_claim=that macOS
        # launches such a bundle
        bundle = mva.build_bundle(self.binary, self.tmp)
        macos = os.path.join(bundle, "Contents", "MacOS")
        real = os.path.join(macos, "cv4pve-vdi.real")
        os.rename(os.path.join(macos, mva.APP_NAME), real)
        os.symlink("cv4pve-vdi.real", os.path.join(macos, mva.APP_NAME))
        with contextlib.redirect_stderr(io.StringIO()):
            dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(os.path.join(
            dest, "Contents", "MacOS", mva.APP_NAME)))

    def test_an_executable_removed_after_the_source_check_is_not_published(self):
        # Value: protects=the installed app from being replaced by a copy with
        # no executable, when the source loses that file between the early layout
        # check and the copy; fails_when=only the source is validated, so both
        # fingerprints describe the same incomplete tree, the change check
        # passes, and the broken copy is swapped in; why_new=the source check and
        # the copy are separate steps with a window between them;
        # seam=shutil.copytree patched to delete the source executable after
        # copying, over a real install; no_claim=that a race is the only way to
        # reach this state
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        real_sweep = mva._sweep_stale

        def sweep_then_break(parent, dest=None):
            # _sweep_stale runs after install()'s source layout check and
            # before the first fingerprint, so removing the executable here
            # puts both fingerprints on the same (now incomplete) tree: the
            # change check passes and only the staged-copy validation can stop
            # the broken publish.
            result = real_sweep(parent, dest)
            with contextlib.suppress(OSError):
                os.unlink(exe)
            return result

        with mock.patch.object(mva, "_sweep_stale",
                               side_effect=sweep_then_break), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("executable", str(ctx.exception))
        self.assertFalse(
            os.path.exists(os.path.join(self.dest_root, "cv4pve-vdi.app")),
            "a bundle with no executable was published")

    def test_destination_inside_the_source_bundle_is_refused(self):
        # Value: protects=the disk from filling up when dest_root is somewhere
        # inside the bundle being installed, which makes copytree walk into its
        # own output and copy the copy; fails_when=only the exact self-install
        # is rejected, so a dest_root of Contents/Resources passes the equality
        # check and recurses; why_new=the equality check reads as complete and
        # is not; seam=real install with dest_root set to the bundle's
        # Contents/Resources; no_claim=that any other pathological dest_root is
        # handled
        bundle = mva.build_bundle(self.binary, self.tmp)
        inside = os.path.join(bundle, "Contents", "Resources")
        with self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=inside)
        self.assertIn("inside the source bundle", str(ctx.exception))
        self.assertEqual(
            [e for e in os.listdir(inside)
             if e.startswith(mva._SCRATCH_PREFIX)], [],
            "a refused install still staged inside the source bundle")

    def test_a_failed_rollback_names_the_backup_it_left_behind(self):
        # Value: protects=an operator facing a failed swap from losing track of
        # the only copy of the app they were running; fails_when=the rollback's
        # OSError is suppressed, so the commit error is all that prints and the
        # previous bundle sits under a scratch name with nothing pointing at it;
        # why_new=the rollback was written as best-effort cleanup and its own
        # failure was never reported; seam=os.rename patched to fail only for
        # the backup-to-dest restore, over a real install with an existing app;
        # no_claim=that the rollback can usually succeed
        bundle = mva.build_bundle(self.binary, self.tmp)
        with contextlib.redirect_stderr(io.StringIO()):
            first = mva.install(bundle, dest_root=self.dest_root)
        staged = os.path.join(self.dest_root, mva._scratch_name("new", 1))
        real_rename = os.rename

        def rename(src, dst):
            name = os.path.basename(str(dst))
            src = str(src)
            # Fail the commit (staged -> dest) so the rollback runs, and then
            # fail the rollback (backup -> dest) so its own failure is what has
            # to be reported.
            if name == "cv4pve-vdi.app" and (".swap.old." in src
                                             or ".swap.new." in src):
                raise OSError(1, "Operation not permitted")
            return real_rename(src, dst)

        os.makedirs(staged)
        captured = io.StringIO()
        with mock.patch.object(mva.os, "rename", side_effect=rename), \
                contextlib.redirect_stderr(captured), \
                self.assertRaises(OSError):
            mva._swap_in(staged, first)
        text = captured.getvalue()
        self.assertIn("could not put the previous bundle back", text)
        leftovers = [e for e in os.listdir(self.dest_root)
                     if mva._is_backup_name(e)]
        self.assertEqual(1, len(leftovers),
                         "the backup the message must name should still exist")
        self.assertIn(leftovers[0], text,
                      "the warning must name the scratch entry that still "
                      "holds the user's app")

    def test_a_source_bundle_that_changes_mid_copy_is_not_published(self):
        # Value: protects=the installed app from being assembled out of two
        # builds, where the executable is one generation and Info.plist is
        # another, so the version Finder shows does not describe the binary
        # that runs; fails_when=install copies file by file with no check, so a
        # rebuild that renames into the same source path mid-copy leaves a mixed
        # staged bundle that is published and reported as success;
        # why_new=copytree's listing happens once, and nothing re-reads the
        # source afterwards; seam=shutil.copy2 patched to mutate the source
        # bundle partway through the copy, then a real install;
        # no_claim=that a concurrent rebuild is common, or that the mixed bytes
        # could be identified after the fact
        bundle = mva.build_bundle(self.binary, self.tmp)
        exe = os.path.join(bundle, "Contents", "MacOS", mva.APP_NAME)
        real_copy2 = shutil.copy2
        real_copytree = shutil.copytree
        state = {"done": 0}

        def copy2(src, dst, *a, **k):
            result = real_copy2(src, dst, *a, **k)
            state["done"] += 1
            # After the first file: a rebuild lands a new executable in the
            # source while the copy is still walking. Firing on the first copy
            # (not the second) keeps it genuinely mid-copy on a host whose
            # bundle has only two files, which is what a Linux build produces
            # with no codesign to add a _CodeSignature member.
            if state["done"] == 1:
                with open(exe, "ab") as fh:
                    fh.write(b"// second build\n")
            return result

        def copytree(*a, **k):
            # copytree's copy_function default is bound at def time, so
            # patching shutil.copy2 would not reach the walk; it has to be
            # handed in. Everything else about the copy is the real thing,
            # including the recursion, which already carries copy2.
            if len(a) < 5 and "copy_function" not in k:
                k["copy_function"] = copy2
            return real_copytree(*a, **k)

        # The mutation fires after the first file, so the walk has to have at
        # least one more file to visit for the change to land mid-copy. A bundle
        # always has Info.plist and the executable, so two is the floor.
        files = [os.path.join(dp, f) for dp, _, fs in os.walk(bundle)
                 for f in fs]
        self.assertGreaterEqual(len(files), 2,
                                "a bundle must have at least two files")
        with mock.patch.object(mva.shutil, "copytree", side_effect=copytree), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(mva.BundleError) as ctx:
            mva.install(bundle, dest_root=self.dest_root)
        self.assertIn("changed while it was being copied", str(ctx.exception))
        self.assertFalse(
            os.path.exists(os.path.join(self.dest_root, "cv4pve-vdi.app")),
            "a refused install still published the mixed bundle")
        self.assertEqual(
            [e for e in os.listdir(self.dest_root)
             if e.startswith(mva._SCRATCH_PREFIX)], [],
            "the mixed staging copy was left behind")

    def test_an_unchanged_source_still_installs(self):
        # Value: protects=the ordinary install from being refused by the
        # generation check itself; fails_when=the fingerprint is not stable
        # across two reads of an untouched tree, e.g. it includes something that
        # moves with each walk; why_new=the check above proves refusal and this
        # proves the check is not simply always true; seam=real install of a real
        # bundle; no_claim=that no filesystem can report a drifting mtime
        bundle = mva.build_bundle(self.binary, self.tmp)
        self.assertEqual(mva._source_fingerprint(bundle),
                         mva._source_fingerprint(bundle),
                         "the fingerprint is not stable for an untouched tree")
        with contextlib.redirect_stderr(io.StringIO()):
            dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(os.path.join(dest, "Contents",
                                                    "Info.plist")))

    def test_registration_failure_does_not_fail_a_committed_install(self):
        # Value: protects=an install that has already replaced the app from
        # being reported as a failure because the best-effort LaunchServices
        # registration could not start; fails_when=the lsregister call is
        # unguarded, so a process that fails to spawn raises OSError, main()
        # prints error: and exits 2, and a requested --install never runs even
        # though the app is already in place; why_new=check=False only covers a
        # process that starts and exits nonzero; seam=os.path.isfile forced to
        # report lsregister present (it is absent on Linux, where _register
        # would otherwise early-return and never reach the guarded call) and
        # subprocess.run patched to raise, over the real install;
        # no_claim=that registration succeeded
        bundle = mva.build_bundle(self.binary, self.tmp)
        real_run = subprocess.run
        real_isfile = os.path.isfile

        def fake_run(argv, *a, **k):
            if argv and str(argv[0]).endswith("lsregister"):
                raise OSError(2, "No such file or directory")
            return real_run(argv, *a, **k)

        def fake_isfile(path):
            # Pretend the LaunchServices helper exists so the guarded call is
            # reached on a host that has no lsregister at all.
            return True if str(path).endswith("lsregister") else real_isfile(path)

        captured = io.StringIO()
        with mock.patch.object(mva.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(mva.os.path, "isfile",
                                  side_effect=fake_isfile), \
                contextlib.redirect_stderr(captured):
            dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(
            os.path.join(dest, "Contents", "Info.plist")))
        self.assertIn("could not register", captured.getvalue())

    def test_quarantine_probe_failure_does_not_fail_a_committed_build(self):
        # Value: protects=a build whose bundle is already published from being
        # reported as failed because the quarantine probe could not start;
        # fails_when=the xattr probe is unguarded, so a spawn failure raises
        # OSError past the build after the swap has committed; why_new=the probe
        # runs after the point of no return, so nothing it can do justifies an
        # error exit; seam=_have forced to report xattr present (it is absent on
        # Linux, where _warn_quarantine would otherwise early-return before the
        # guarded call) and subprocess.run patched to raise only for xattr;
        # no_claim=that the quarantine state was determined
        real_run = subprocess.run

        def fake_run(argv, *a, **k):
            if argv and os.path.basename(str(argv[0])) == "xattr":
                raise OSError(2, "No such file or directory")
            return real_run(argv, *a, **k)

        captured = io.StringIO()
        with mock.patch.object(mva.subprocess, "run", side_effect=fake_run), \
                mock.patch.object(mva, "_have",
                                  side_effect=lambda t: t == "xattr"), \
                contextlib.redirect_stderr(captured):
            bundle = mva.build_bundle(self.binary, self.tmp)
        self.assertTrue(os.path.isfile(
            os.path.join(bundle, "Contents", "Info.plist")))
        self.assertIn("could not check for quarantine", captured.getvalue())

    def test_planted_symlink_at_the_staging_name_does_not_eat_its_target(self):
        # Value: protects=whatever a symlink at the staging name points at, and
        # the run itself, when the staging name is already taken by a link;
        # fails_when=install calls rmtree on the entry unconditionally, so
        # rmtree refuses with "Cannot call rmtree on a symbolic link" and the
        # install dies on a confusing message, or a dangling symlink slips past
        # an exists() check and breaks copytree instead; why_new=the staging name
        # is predictable and /Applications is group-writable, so the entry can
        # pre-exist without being ours; seam=real install with a symlink at the
        # staging name; no_claim=that install detects a hostile symlink as
        # opposed to a stale one, only that its target survives
        bundle = mva.build_bundle(self.binary, self.tmp)
        victim = os.path.join(self.tmp, "victim")
        os.makedirs(victim)
        with open(os.path.join(victim, "DATA"), "w") as fh:
            fh.write("must survive")
        staged = os.path.join(self.dest_root, mva._scratch_name("new"))
        os.symlink(victim, staged)
        dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(os.path.join(victim, "DATA")),
                        "install destroyed the symlink's target")
        self.assertFalse(os.path.islink(staged))
        self.assertTrue(os.path.isfile(
            os.path.join(dest, "Contents", "Info.plist")))

    def test_dangling_symlink_at_the_staging_name_is_replaced(self):
        # Value: protects=an install proceeding when the staging name is held by
        # a symlink whose target no longer exists; fails_when=the stale-entry
        # cleanup uses os.path.exists(), which reports False for a dangling link,
        # so the link survives and copytree fails on a path that looks free;
        # why_new=exists() is the obvious predicate and is the wrong one for
        # symlinks; seam=real install with a link to a path never created;
        # no_claim=anything about who created the link
        bundle = mva.build_bundle(self.binary, self.tmp)
        staged = os.path.join(self.dest_root, mva._scratch_name("new"))
        os.symlink(os.path.join(self.tmp, "never-created"), staged)
        dest = mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(
            os.path.join(dest, "Contents", "Info.plist")))

    def test_failed_restore_keeps_every_backup(self):
        # Value: protects=the remaining recovery candidates when the newest
        # backup cannot be renamed back (a permissions problem, a full disk, a
        # rename across devices); fails_when=the sweep suppresses the rename
        # error, announces a restore that did not happen, and deletes the other
        # backups, so a later failure leaves the user with nothing at all;
        # why_new=the restore branch is the only place the tool tries to undo
        # someone else's interrupted swap, and it was written to assume success;
        # seam=_sweep_stale called directly with os.rename patched to fail;
        # no_claim=that any particular reason the rename fails is handled
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        older = os.path.join(self.dest_root, mva._scratch_name("old", 111))
        newer = os.path.join(self.dest_root, mva._scratch_name("old", 222))
        os.rename(dest, older)
        shutil.copytree(older, newer)
        # Drive the sweep's ordering key directly (utime cannot set ctime) so
        # the rename that is forced to fail is the *newest* candidate on every
        # host, not whichever one listdir happened to report first.
        ages = {os.path.basename(older): (5_000.0, 100.0),
                os.path.basename(newer): (1_000.0, 9_000.0)}
        real_lstat = os.lstat
        now = time.time()

        class _St:
            def __init__(self, real, born, mtime):
                self._real = real
                self.st_ctime = born
                self.st_mtime = mtime
                self.st_mode = real.st_mode

            def __getattr__(self, name):
                return getattr(self._real, name)

        def aged_lstat(path, *a, **k):
            real = real_lstat(path, *a, **k)
            stamp = ages.get(os.path.basename(str(path)))
            return real if stamp is None else _St(
                real, now - stamp[0], now - stamp[1])

        captured = io.StringIO()
        with mock.patch.object(mva.os, "rename",
                               side_effect=OSError(1, "not permitted")), \
                mock.patch.object(mva.os, "lstat", side_effect=aged_lstat), \
                contextlib.redirect_stderr(captured):
            mva._sweep_stale(self.dest_root, dest)
        text = captured.getvalue().lower()
        self.assertIn("could not be restored", text)
        self.assertNotIn("was restored", text)
        self.assertTrue(os.path.isdir(older), "the older backup was deleted")
        self.assertTrue(os.path.isdir(newer), "the newer backup was deleted")

    def test_sweep_removes_a_plain_file_at_a_scratch_name(self):
        # Value: protects=a scratch name from being permanently occupied by a
        # file the sweep cannot delete; rmtree's ignore_errors swallows its
        # refusal silently, and a later run whose backup name collides with the
        # survivor then fails its rename onto an existing file; a swap that
        # moved a non-directory dest aside puts exactly this shape there;
        # fails_when=_remove_scratch handles only links and directories and lets
        # rmtree's no-op stand; why_new=the third kind a scratch name can hold
        # was never enumerated; seam=_sweep_stale over a scratch-named plain
        # file with its owner forced dead; no_claim=that the file is worthless
        with open(os.path.join(self.dest_root,
                               mva._scratch_name("old", 4245)), "w") as fh:
            fh.write("not a bundle")
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        os.makedirs(dest)
        with contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.dest_root, dest)
        self.assertEqual(
            [e for e in os.listdir(self.dest_root)
             if e.startswith(mva._SCRATCH_PREFIX)], [],
            "a plain file at a scratch name survived the sweep")

    def test_a_plain_file_at_the_target_is_replaced_and_cleaned(self):
        # Value: protects=the destination directory from accumulating a moved-
        # aside file that no later cleanup can delete; the swap moves whatever
        # exists at dest aside, including a stray file, and its post-commit
        # cleanup used rmtree, which cannot remove a file and reports nothing;
        # fails_when=the post-commit cleanup is rmtree(ignore_errors) rather
        # than the three-kind remover; why_new=the swap was written against dest
        # being a bundle or nothing; seam=real install with a plain file planted
        # at the target; no_claim=that a file at the target is common
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        with open(dest, "w") as fh:
            fh.write("a stray file where the app belongs")
        bundle = mva.build_bundle(self.binary, self.tmp)
        with contextlib.redirect_stderr(io.StringIO()):
            got = mva.install(bundle, dest_root=self.dest_root)
        self.assertFalse(os.path.islink(got))
        self.assertTrue(os.path.isdir(got))
        self.assertEqual(
            [e for e in os.listdir(self.dest_root)
             if e.startswith(mva._SCRATCH_PREFIX)], [],
            "the moved-aside file was left behind under a scratch name")

    def test_sweep_spares_a_live_run_staging_copy(self):
        # Value: protects=a second concurrent build or install to the same
        # destination from having its in-flight staging copy deleted by the
        # first one's sweep; fails_when=the sweep deletes every scratch name it
        # recognises, so build B removes build A's staging tree and A fails on
        # its next write or rename; why_new=the sweep predates any notion of
        # ownership, and the scratch names only carried a pid as a label;
        # seam=_sweep_stale called directly with _pid_alive patched;
        # no_claim=that two runs cannot still collide some other way
        live_pid, dead_pid = _fixture_pid(1), _fixture_pid(2)
        live = os.path.join(self.dest_root,
                            mva._scratch_name("new", live_pid))
        dead = os.path.join(self.dest_root,
                            mva._scratch_name("new", dead_pid))
        for path in (live, dead):
            os.makedirs(path)
        with _live_owner_pids(live_pid):
            mva._sweep_stale(self.dest_root,
                             os.path.join(self.dest_root, "nothing.app"))
        self.assertTrue(os.path.isdir(live),
                        "a live run's staging copy was deleted")
        self.assertFalse(os.path.isdir(dead),
                         "a dead run's leftover should be swept")

    def test_staging_copy_is_pid_tagged(self):
        # Value: protects=each install renaming only the bytes it copied, which
        # is what the pid in the staging name buys; fails_when=install() stages
        # at a fixed name, so two installs to one dest_root can have A rename
        # B's bundle and report success for its own; why_new=the fixed name was
        # invisible while only one install at a time was ever considered;
        # seam=install with _swap_in capturing the staged path; no_claim=that
        # two installs are safe against every interleaving
        bundle = mva.build_bundle(self.binary, self.tmp)
        staged_paths = []

        def spy_swap(staged, dest, before_swap=None):
            staged_paths.append(os.path.basename(staged))

        with mock.patch.object(mva, "_swap_in", side_effect=spy_swap):
            mva.install(bundle, dest_root=self.dest_root)
        self.assertEqual(len(staged_paths), 1)
        name = staged_paths[0]
        self.assertTrue(name.startswith(mva._SCRATCH_PREFIX + mva._SCRATCH_MARK + "new."),
                        f"staging name is not pid-tagged: {name}")
        self.assertEqual(name.rsplit(".", 1)[1], str(os.getpid()))

    def test_orphaned_backup_is_restored_not_swept(self):
        # Value: protects=the last working app when a run is killed by
        # something Python cannot intercept (SIGKILL, OOM, power loss) between
        # moving the old bundle aside and renaming the new one in, which leaves
        # the destination empty and the only copy of the app under a scratch
        # name; fails_when=the sweep treats every scratch name as garbage, so
        # the next run deletes the surviving copy; why_new=the sweep exists to
        # clean up exactly this leftover, so it was the obvious thing to get
        # wrong; seam=the post-crash state created by hand; no_claim=that a
        # real SIGKILL can be caught
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        marker = os.path.join(dest, "Contents", "Resources", "KEEP")
        with open(marker, "w") as fh:
            fh.write("the only copy")
        backup = os.path.join(self.dest_root,
                             mva._scratch_name("old", 4245))
        os.rename(dest, backup)          # crash lands here
        self.assertFalse(os.path.exists(dest))
        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            mva._sweep_stale(self.dest_root, dest)
        self.assertIn("interrupted", captured.getvalue())
        self.assertTrue(os.path.isfile(marker),
                        "the surviving copy was deleted instead of restored")
        self.assertFalse(os.path.exists(backup),
                         "the restored copy should not remain under its "
                         "scratch name")

    def test_install_recovers_after_a_crashed_swap(self):
        # Value: protects=install() actually invoking recovery, i.e. the user
        # getting back the bundle they had after a run was killed mid-swap;
        # fails_when=the sweep deletes the survivor and install publishes a
        # fresh bundle into a directory that has lost the previous app, which a
        # bare "the plist exists" assertion cannot tell apart from a real
        # restore; why_new=recovering by re-running is the only recovery a user
        # will attempt; seam=a marker only the old bundle carries, plus a
        # publication forced to fail after the sweep so the marker's presence
        # at the target can only come from the restore; no_claim=that a real
        # SIGKILL can be caught
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        marker = os.path.join(dest, "Contents", "Resources", "OLD-ONLY")
        with open(marker, "w") as fh:
            fh.write("only the installed copy has this")
        backup = os.path.join(self.dest_root,
                             mva._scratch_name("old", 4245))
        os.rename(dest, backup)
        # Fail the publication, after the sweep has had its chance to restore,
        # so the only way the marker can be back at the target is the restore.
        with mock.patch.object(mva, "_swap_in",
                               side_effect=OSError("forced")), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(OSError):
            mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(marker),
                        "install() did not restore the interrupted bundle")

    def test_orphaned_backup_restores_the_most_recent(self):
        # Value: protects=the newest backup being the one restored when more
        # than one survived; fails_when=the choice keys on the pid in the name,
        # which says nothing about order, so an older app is restored and the
        # newer one is deleted; why_new=two interrupted runs in a row is
        # plausible after a user retries a failing install; seam=_sweep_stale
        # called directly with the ordering key (st_ctime) supplied by a patched
        # lstat and _pid_alive forced False, since pid 1 is launchd and would
        # otherwise be spared as a live owner; no_claim=that either copy is the
        # right one to keep
        #
        # The order is driven through lstat rather than os.utime because the
        # sweep orders backups by creation time, and utime cannot set ctime.
        # Two backups made back-to-back share a ctime at the runner's clock
        # granularity, which would leave the choice to os.listdir order and make
        # the assertion pass or fail on the filesystem's timestamp resolution.
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        older = os.path.join(self.dest_root, mva._scratch_name("old", 999))
        newer = os.path.join(self.dest_root, mva._scratch_name("old", 1))
        os.rename(dest, older)
        with open(os.path.join(older, "Contents", "Resources", "WHICH"),
                  "w") as fh:
            fh.write("OLDER")
        shutil.copytree(older, newer)
        with open(os.path.join(newer, "Contents", "Resources", "WHICH"),
                  "w") as fh:
            fh.write("NEWER")
        # ctime says `newer` was moved aside last; mtime says the opposite, the
        # way it does in a real interrupted install, where a moved-aside backup
        # keeps whatever mtime the bundle it contains was built with. A sweep
        # keyed on mtime therefore restores OLDER and fails here rather than
        # merely tying on a coarse clock.
        ages = {os.path.basename(older): (5_000.0, 100.0),
                os.path.basename(newer): (1_000.0, 9_000.0)}
        real_lstat = os.lstat
        now = time.time()

        class _St:
            def __init__(self, real, born, mtime):
                self._real = real
                self.st_ctime = born
                self.st_mtime = mtime
                self.st_mode = real.st_mode

            def __getattr__(self, name):
                return getattr(self._real, name)

        def aged_lstat(path, *a, **k):
            real = real_lstat(path, *a, **k)
            stamp = ages.get(os.path.basename(str(path)))
            return real if stamp is None else _St(
                real, now - stamp[0], now - stamp[1])

        with mock.patch.object(mva, "_pid_alive", return_value=False), \
                mock.patch.object(mva.os, "lstat", side_effect=aged_lstat), \
                contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.dest_root, dest)
        with open(os.path.join(dest, "Contents", "Resources", "WHICH")) as fh:
            self.assertEqual(fh.read(), "NEWER")

    def test_sweep_restores_when_build_target_is_missing(self):
        # Value: protects=build_bundle() invoking recovery, so a build into a
        # directory whose previous bundle was left moved-aside by an
        # interrupted build gets that bundle back rather than a fresh one over
        # a lost original; fails_when=the build-side sweep is not given the
        # target path, so it deletes the survivor, and a bare "the bundle
        # directory exists" assertion still passes because the build publishes
        # a new one; why_new=the build and install call sites differ and only
        # one was obvious; seam=a marker only the old bundle carries, plus a
        # publication forced to fail after the sweep; no_claim=that the
        # recovered bundle is the version the user wanted
        bundle = mva.build_bundle(self.binary, self.tmp)
        marker = os.path.join(bundle, "Contents", "Resources", "OLD-ONLY")
        with open(marker, "w") as fh:
            fh.write("only the previous bundle has this")
        backup = os.path.join(self.tmp, mva._scratch_name("old", 4242))
        os.rename(bundle, backup)
        with mock.patch.object(mva, "_swap_in",
                               side_effect=OSError("forced")), \
                contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(OSError):
            mva.build_bundle(self.binary, self.tmp)
        self.assertTrue(os.path.isfile(marker),
                        "build_bundle() did not restore the interrupted bundle")

    def test_swap_rollback_restores_the_previous_bundle(self):
        # Value: protects=the installed app when the final rename fails, the
        # one failure the move-aside-then-rename design exists to survive;
        # fails_when=the rollback in _swap_in is removed, leaving only a
        # pid-suffixed backup where the working app was; why_new=a full disk
        # mid-rename is the realistic case and no prior test reached the
        # rollback at all; seam=os.rename patched to fail on the second call;
        # no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        marker = os.path.join(dest, "Contents", "Resources", "KEEP")
        with open(marker, "w") as fh:
            fh.write("previous install")
        real_rename = os.rename
        calls = []

        def flaky(src, dst):
            calls.append((src, dst))
            if len(calls) == 2:
                raise OSError(28, "No space left on device")
            return real_rename(src, dst)

        with mock.patch.object(mva.os, "rename", side_effect=flaky), \
                self.assertRaises(OSError):
            mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(marker),
                        "the previous bundle was not restored")
        self.assertEqual(
            [e for e in os.listdir(self.dest_root)
             if e.startswith(mva._SCRATCH_PREFIX)], [])

    def test_interrupted_swap_restores_the_previous_bundle(self):
        # Value: protects=the installed app when the user interrupts mid-swap;
        # fails_when=the rollback catches only OSError and a Ctrl-C leaves the
        # app moved aside under a scratch name; why_new=the swap is the last
        # thing a build does, so it is where an interrupt lands;
        # seam=os.rename patched to raise KeyboardInterrupt on the second call;
        # no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        dest = mva.install(bundle, dest_root=self.dest_root)
        marker = os.path.join(dest, "Contents", "Resources", "KEEP")
        with open(marker, "w") as fh:
            fh.write("previous install")
        real_rename = os.rename
        calls = []

        def flaky(src, dst):
            calls.append((src, dst))
            if len(calls) == 2:
                raise KeyboardInterrupt
            return real_rename(src, dst)

        with mock.patch.object(mva.os, "rename", side_effect=flaky), \
                self.assertRaises(KeyboardInterrupt):
            mva.install(bundle, dest_root=self.dest_root)
        self.assertTrue(os.path.isfile(marker))

    def test_relative_dest_root_cannot_clobber_a_bystander(self):
        # Value: protects=a cv4pve-vdi.app already in the current working
        # directory from an install whose dest_root was meant to be absolute;
        # fails_when=the isabs guard is removed, or the guard order lets a
        # later check satisfy the test by accident; why_new=dest_root is a
        # parameter the next caller can pass anything to; seam=os.chdir into a
        # decoy directory; no_claim=CLI reachability (the flag is hardcoded)
        bundle = mva.build_bundle(self.binary, self.tmp)
        cwd = os.path.join(self.tmp, "cwd")
        bystander = os.path.join(cwd, "cv4pve-vdi.app", "Contents")
        os.makedirs(bystander)
        with open(os.path.join(bystander, "Info.plist"), "w") as fh:
            fh.write("USER'S OWN APP")
        previous = os.getcwd()
        os.chdir(cwd)
        try:
            with self.assertRaises(mva.BundleError):
                mva.install(bundle, dest_root=".")
        finally:
            os.chdir(previous)
        with open(os.path.join(bystander, "Info.plist")) as fh:
            self.assertEqual(fh.read(), "USER'S OWN APP")

    def test_missing_dest_root_is_refused_before_anything_moves(self):
        # Value: protects=an existing install from a dest_root typo;
        # fails_when=the isdir(dest_root) guard is removed or ordered after a
        # write; why_new=the earlier version of this test passed a plain file
        # as the bundle, so a different guard answered first and this guard was
        # never reached; seam=a real bundle and a nonexistent dest_root;
        # no_claim=none
        bundle = mva.build_bundle(self.binary, self.tmp)
        with self.assertRaises(mva.BundleError):
            mva.install(bundle, dest_root=os.path.join(self.tmp, "nope"))



class ScratchOwnershipTests(unittest.TestCase):
    """The pid-reuse discrimination and the deletion of scratch entries that
    are not directories."""

    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.addCleanup(shutil.rmtree, self.tmp, ignore_errors=True)
        self.owner = _fixture_pid(7)

    def _entry(self, kind="old", offset=0, pid=None):
        """A scratch entry name plus a stat whose ctime is `offset` seconds
        old. The ownership decision reads st_ctime, so the test controls that
        directly rather than through the filesystem (utime cannot set ctime)."""
        name = mva._scratch_name(kind, pid if pid is not None else self.owner)
        if kind == "stage":
            # stage names must carry tempfile's suffix to be recognised; the
            # helper is only used for old/new here, but keep it honest.
            name = name + ".abcdef"
        path = os.path.join(self.tmp, name)
        os.makedirs(path)
        when = time.time() - offset
        st = os.lstat(path)

        class _St:
            st_ctime = when
            st_mtime = when
            st_mode = st.st_mode
        return name, _St()

    def test_a_live_owner_younger_than_its_entry_is_a_recycled_pid(self):
        # Value: protects=a rewrap from failing forever because some unrelated
        # process happens to hold the number a dead run tagged into a backup;
        # fails_when=liveness is only "the pid exists", so the sweep spares an
        # orphaned backup permanently and the executable inside it stays
        # unreachable; why_new=the ownership check predates the age check, and
        # a live pid was taken as proof of a live run; seam=_entry_is_owned_by_live_run
        # called directly with both halves of liveness mocked and the entry's
        # ctime set by hand; no_claim=that the sweep then restores it (covered
        # by the restore tests)
        name, st = self._entry(offset=3600)
        with mock.patch.object(mva, "_pid_alive", return_value=True), \
                mock.patch.object(mva, "_process_age_seconds",
                                  return_value=10.0):
            self.assertFalse(mva._entry_is_owned_by_live_run(name, st),
                             "a process 10s old cannot own a 1h entry")

    def test_a_live_owner_at_least_as_old_as_its_entry_still_owns_it(self):
        # Value: protects=a concurrent run's in-flight scratch from being
        # deleted out from under it; fails_when=the age comparison is inverted
        # or the slack is dropped, so an older owner looks like a recycled pid;
        # why_new=the direction of this comparison is the whole safety property,
        # and the opposite direction is the bug the check exists to prevent;
        # seam=_entry_is_owned_by_live_run called directly; no_claim=that ps is
        # consulted correctly (the parse is tested separately)
        name, st = self._entry(offset=10)
        for age in (10.0, 3600.0, 86400.0):
            with mock.patch.object(mva, "_pid_alive", return_value=True), \
                    mock.patch.object(mva, "_process_age_seconds",
                                      return_value=age):
                self.assertTrue(mva._entry_is_owned_by_live_run(name, st),
                                f"owner age {age} must own the entry")

    def test_an_unanswerable_age_spares_the_entry(self):
        # Value: protects=a live run's backup when ps cannot be consulted or
        # its output cannot be read; fails_when=an unknown age is treated as a
        # recycled pid, so a missing ps deletes a running install's only copy of
        # the previous app; why_new=the age check adds a lookup that can fail
        # for reasons unrelated to whether the owner is real; seam=both ps
        # failure modes (OSError and a nonzero exit) plus an unparseable field;
        # no_claim=that ps is present on any particular system
        name, st = self._entry(offset=3600)
        with mock.patch.object(mva, "_pid_alive", return_value=True), \
                mock.patch.object(mva, "_process_age_seconds",
                                  return_value=None):
            self.assertTrue(mva._entry_is_owned_by_live_run(name, st))
        # Each way ps can fail to answer, driven through the real lookup rather
        # than by patching it: ps cannot start, ps exits nonzero, and ps prints
        # something that is not an elapsed time.
        with mock.patch.object(mva.subprocess, "run",
                               side_effect=OSError(2, "no ps")):
            self.assertIsNone(mva._process_age_seconds(self.owner))
        # The nonzero-exit row carries a *parseable* age, so only the exit
        # status can answer None: with unparseable stdout the parse would
        # reject it and the returncode guard could be deleted unnoticed.
        for proc in (subprocess.CompletedProcess(
                ["ps"], 1, "00:05", "operation not permitted"),
                     subprocess.CompletedProcess(["ps"], 0, "howdy", "")):
            with mock.patch.object(mva.subprocess, "run", return_value=proc):
                self.assertIsNone(mva._process_age_seconds(self.owner),
                                  f"ps exit {proc.returncode} "
                                  f"{proc.stdout!r} is not an age")

    def test_pid_alive_reads_the_three_os_kill_answers(self):
        # Value: protects=a live scratch entry owned by another user's process
        # from being swept as an orphan; os.kill raises PermissionError (EPERM)
        # when the pid exists but belongs to someone else, and reading that as
        # "dead" deletes a running install's backup; fails_when=the EPERM branch
        # returns False; why_new=every ownership test patches _pid_alive out, so
        # the helper's own body has never run under test; seam=_pid_alive called
        # directly with os.kill patched to each of its three outcomes;
        # no_claim=that a real foreign pid can be signalled here
        with mock.patch.object(mva.os, "kill",
                               side_effect=PermissionError(1, "denied")):
            self.assertTrue(mva._pid_alive(4321),
                            "EPERM means the pid exists and is alive")
        with mock.patch.object(mva.os, "kill",
                               side_effect=ProcessLookupError(3, "gone")):
            self.assertFalse(mva._pid_alive(4321),
                             "ESRCH means the owner is gone")
        with mock.patch.object(mva.os, "kill", return_value=None):
            self.assertTrue(mva._pid_alive(4321))

    def test_a_pause_after_the_ps_sample_does_not_evict_a_live_owner(self):
        # Value: protects a fresh entry owned by a just-started process from
        # being called recycled when the sweeper pauses between sampling the
        # process age and comparing it; fails_when=the entry's age is derived
        # from a clock read after the pause rather than bracketing the ps
        # sample, so the pause inflates the difference and a live owner's entry
        # is deleted; why_new=the first version read time.time() once, after the
        # ps call, so any delay between the sample and the comparison counted
        # against the owner; seam=time.time patched to advance during the ps
        # lookup, with a fresh entry and a young owner; no_claim=that real
        # sweeps pause at all
        name, _ = self._entry(offset=0)
        # The entry's creation time and the clock the code reads must be on the
        # same scale, or the comparison is between unrelated epochs and the
        # assertion holds for any implementation. Pin both to a fixed epoch.
        now = 1_700_000_000.0
        clock = [now]

        class _St:
            st_ctime = now          # created at the same instant as "now"
            st_mtime = now
            st_mode = 0o040700

        stall = 10.0
        owner_age = 3.0

        def age_after_pause(pid):
            # ps samples the age as of `now`, and the sweeper then stalls before
            # comparing. The stall must exceed owner_age + _PID_REUSE_SLACK_S so
            # an implementation that reads the clock *after* the stall (rather
            # than bracketing the sample) crosses the slack and is caught.
            clock[0] += stall
            return owner_age

        with mock.patch.object(mva, "_pid_alive", return_value=True), \
                mock.patch.object(mva, "_process_age_seconds",
                                  side_effect=age_after_pause), \
                mock.patch.object(mva.time, "time", lambda: clock[0]):
            self.assertTrue(
                mva._entry_is_owned_by_live_run(name, _St()),
                f"a {stall:g}s pause after the ps sample made a live owner "
                f"look recycled")

    def test_a_stage_with_a_copied_mtime_is_judged_by_its_creation(self):
        # Value: protects=a live install's staging directory from being deleted
        # mid-run; install() stages with copytree, which copies the source
        # bundle's mtime onto the stage, so a stage built from a day-old bundle
        # carries a day-old mtime while its owner is seconds old;
        # fails_when=the ownership decision reads st_mtime, so the sweep sees a
        # day-old entry owned by a seconds-old pid, calls the pid recycled, and
        # rmtree's the stage before it can be published; why_new=the age check
        # was written against build_bundle's scratch (whose mtime is its own) and
        # did not consider install()'s copytree stage; seam=_entry_is_owned_by_live_run
        # with an st whose mtime is old and ctime is fresh; no_claim=that
        # copytree is the only way an mtime can predate its owner
        name, _ = self._entry(kind="old", offset=0)
        path = os.path.join(self.tmp, name)
        real = os.lstat(path)
        old = time.time() - 86400

        class _St:
            # copytree copies the source's mtime onto the stage: old mtime,
            # fresh ctime (ctime is when the entry appeared, which copytree
            # cannot set).
            st_mtime = old
            st_ctime = time.time()
            st_mode = real.st_mode
        with mock.patch.object(mva, "_pid_alive", return_value=True), \
                mock.patch.object(mva, "_process_age_seconds",
                                  return_value=5.0):
            self.assertTrue(
                mva._entry_is_owned_by_live_run(name, _St()),
                "a fresh stage whose mtime was copied from an old source must "
                "not be judged by that mtime")

    def test_this_process_never_owns_a_scratch_entry(self):
        # Value: protects=a run's own in-flight scratch from being swept by
        # itself, which is the case a build hits on every rewrap; fails_when=the
        # os.getpid() short-circuit is removed, so the sweep asks ps about its
        # own process and a young interpreter looks like a recycled pid and
        # deletes the entry it is about to rename; why_new=the short-circuit is
        # separate from the liveness rule and only visible as a branch;
        # seam=_entry_is_owned_by_live_run with the owner forced to getpid();
        # no_claim=that a live foreign owner is spared (covered above)
        name, st = self._entry(pid=os.getpid(), offset=3600)
        # The owner is this process and it is both alive and older than the
        # entry, so every liveness test says "live". Only the getpid
        # short-circuit makes the answer no, which is what a run must get for
        # its own in-flight scratch.
        with mock.patch.object(mva, "_pid_alive", return_value=True), \
                mock.patch.object(mva, "_process_age_seconds",
                                  return_value=86400.0):
            self.assertFalse(mva._entry_is_owned_by_live_run(name, st))

    def test_parse_etime_accepts_ps_shapes_and_rejects_others(self):
        # Value: protects=the age comparison from reading a malformed elapsed
        # field as a number, which would decide whether a live run's backup gets
        # deleted; fails_when=the parser is loosened to accept anything with
        # digits, or tightened so the day and hour forms are refused and every
        # long-lived owner looks unanswerable; why_new=ps formats this field
        # four different ways depending on the age, and only one of them is
        # obvious; seam=_parse_etime called directly on captured shapes;
        # no_claim=that ps emits any particular shape on a given macOS release
        for text, want in (
                ("00:03", 3), ("12:34", 754), ("1:02:03", 3723),
                ("01-02:03:04", 93784), ("00:00", 0)):
            self.assertEqual(want, mva._parse_etime(text), text)
        for bad in ("", "  ", "abc", "12", "1:2:3:4", "-01:02",
                    "1-02:03", "01-02:03:0", "1:2:x", "01:02:03.5"):
            self.assertIsNone(mva._parse_etime(bad), bad)

    def test_a_dangling_symlink_at_a_scratch_name_is_removed(self):
        # Value: protects=every later build in a destination from a scratch name
        # that can never be deleted; fails_when=the sweep only calls rmtree,
        # which refuses a symlink, so the entry survives each sweep and once its
        # target is gone the sweep raises on it instead of clearing it;
        # why_new=scratch names are always directories in the happy path, so the
        # symlink case only appears from a planted or half-done swap;
        # seam=_remove_scratch called directly on a link whose target is then
        # deleted; no_claim=that the sweep notices a symlink it did not create
        # (it does, and this is what removes it)
        gone = os.path.join(self.tmp, "target")
        os.makedirs(gone)
        link = os.path.join(self.tmp, mva._scratch_name("old", 4321))
        os.symlink(gone, link)
        shutil.rmtree(gone)
        self.assertTrue(os.path.islink(link))
        mva._remove_scratch(link)
        self.assertFalse(os.path.lexists(link))

    def test_a_live_scratch_symlink_is_left_alone(self):
        # Value: protects=a concurrent run's staging entry even when it is a
        # symlink rather than a directory; fails_when=the delete pass decides
        # liveness again after the selection pass already spared the entry, so
        # an owner that dies in between leaves the entry neither restored nor
        # spared; why_new=the sweep used to ask twice, and the answer can change
        # between the asks; seam=_sweep_stale with a liveness mock that flips
        # after its first call; no_claim=that the flip is caused by a real
        # process exiting
        name = mva._scratch_name("old", _fixture_pid(8))
        link = os.path.join(self.tmp, name)
        os.symlink(os.path.join(self.tmp, "nowhere"), link)
        calls = []

        def flipping(pid):
            calls.append(pid)
            return len(calls) == 1

        with mock.patch.object(mva, "_pid_alive", side_effect=flipping), \
                mock.patch.object(mva, "_process_age_seconds",
                                  return_value=86400.0), \
                contextlib.redirect_stderr(io.StringIO()):
            mva._sweep_stale(self.tmp,
                             os.path.join(self.tmp, "cv4pve-vdi.app"))
        self.assertTrue(os.path.lexists(link),
                        "the delete pass re-decided liveness and removed an "
                        "entry the selection pass had spared")
        self.assertEqual(1, len(calls),
                         "liveness was decided more than once for one entry")


class CliTests(unittest.TestCase):
    def test_out_defaults_to_the_binaries_directory(self):
        # Value: protects=the documented default ("beside the binary") from
        # silently becoming the working directory, which would scatter bundles
        # wherever the tool happened to be run from; fails_when=the default is
        # os.getcwd() rather than the binary's dirname; why_new=every other CLI
        # test passes --out explicitly, so none of them reads the default;
        # seam=main() called with --binary inside a subdirectory and no --out;
        # no_claim=that the default is the friendliest possible choice
        tmp = tempfile.mkdtemp()
        try:
            sub = os.path.join(tmp, "downloads")
            os.makedirs(sub)
            binary = os.path.join(sub, "cv4pve-vdi")
            _fake_binary(binary)
            out = io.StringIO()
            with contextlib.redirect_stdout(out), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = mva.main(["--binary", binary])
            self.assertEqual(0, rc)
            self.assertEqual(os.path.join(sub, "cv4pve-vdi.app"),
                             out.getvalue().strip())
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def tearDown(self):
        # A test that made a directory unwritable must not leave it that way
        # for the rmtree the test itself does.
        for name in getattr(self, "readonly_dirs", []):
            with contextlib.suppress(OSError):
                os.chmod(name, 0o700)

    def _run_main(self, argv):
        """Run the CLI and return (exit_code, stdout, stderr)."""
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(err):
            rc = mva.main(argv)
        return rc, out.getvalue(), err.getvalue()

    def assert_one_error_line(self, err):
        """The project's error contract: exactly one line, beginning error:."""
        lines = err.splitlines()
        self.assertEqual(
            len(lines), 1,
            f"expected one error line, got {len(lines)}: {lines!r}")
        self.assertTrue(lines[0].startswith("error: "),
                        f"error line lost its prefix: {lines[0]!r}")

    def test_version_with_a_control_character_is_refused_cleanly(self):
        # Value: protects=the tool's one error: line and exit 2 for a --version
        # containing a character plistlib's XML writer cannot emit;
        # fails_when=the value reaches plistlib.dump unchanged, which raises
        # ValueError that main() does not catch, so the CLI prints a traceback;
        # why_new=main() catches BundleError and OSError only, and a
        # serialisation failure is neither; seam=real main() against a real
        # build; no_claim=that any particular version string is valid
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            rc, _, err = self._run_main(["--binary", binary, "--out", tmp,
                                         "--version", "1.0\x01"])
            self.assertEqual(rc, 2)
            self.assert_one_error_line(err)
            self.assertNotIn("Traceback", err)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_valid_version_override_reaches_the_plist(self):
        # Value: protects=--version 9.9.9 reaching the plist, so the refusal
        # above cannot be satisfied by rejecting every version; fails_when=the
        # printable-ASCII check is strict enough to reject a normal version;
        # why_new=a validation branch needs its permissive side pinned;
        # seam=real main() and plistlib.load; no_claim=that LaunchServices
        # renders the string in any particular way
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            rc, _, err = self._run_main(["--binary", binary, "--out", tmp,
                                         "--version", "9.9.9"])
            self.assertEqual(rc, 0, err)
            with open(os.path.join(tmp, "cv4pve-vdi.app", "Contents",
                                   "Info.plist"), "rb") as fh:
                plist = plistlib.load(fh)
            self.assertEqual(plist["CFBundleVersion"], "9.9.9")
            self.assertEqual(plist["CFBundleShortVersionString"], "9.9.9")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_failure_prints_exactly_one_error_line_on_stderr(self):
        # Value: protects=the stated contract that every failure mode is one
        # line beginning error: on stderr, which is what a caller greps;
        # fails_when=a message embeds a toolchain's multi-line stderr, or the
        # text goes to stdout, or the prefix is dropped; why_new=every prior CLI
        # test asserted only the exit code, so all three mutants survived;
        # seam=build_bundle patched to raise a multi-line message; no_claim=the
        # real toolchain's own wording
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            with mock.patch.object(
                    mva, "build_bundle",
                    side_effect=mva.BundleError("sips failed (13):\n"
                                                "Error: cannot extract\n"
                                                "Try 'sips --help'")):
                rc, out, err = self._run_main(["--binary", binary,
                                               "--out", tmp])
            self.assertEqual(rc, 2)
            self.assertEqual(out, "")
            self.assert_one_error_line(err)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_toolchain_failure_stays_on_one_line(self):
        # Value: protects=a real sips or iconutil failure, whose own stderr is
        # multi-line, from spilling past the one-line contract; fails_when=_run
        # interpolates proc.stderr without flattening it; why_new=this is the
        # only path where the message text comes from outside this module;
        # seam=a .png whose bytes are not a PNG, so sips really fails;
        # no_claim=sips's exit code for any particular corruption
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            bogus = os.path.join(tmp, "not-really.png")
            with open(bogus, "wb") as fh:
                fh.write(b"definitely not a png")
            rc, out, err = self._run_main(["--binary", binary, "--out", tmp,
                                           "--icon", bogus])
            self.assertEqual(rc, 2)
            self.assertEqual(out, "")
            self.assert_one_error_line(err)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_flags_reach_build_bundle(self):
        # Value: protects=--icon and --version actually arriving at the
        # bundler; fails_when=main drops one and the build silently uses the
        # default; why_new=the CLI test that patched build_bundle never looked
        # at the arguments; seam=build_bundle patched and inspected;
        # no_claim=that the bundler honours them (covered above)
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            icon = os.path.join(tmp, "icon.png")
            with open(icon, "wb") as fh:
                fh.write(b"\x89PNG\r\n\x1a\n")
            with mock.patch.object(mva, "build_bundle",
                                   return_value="/x/cv4pve-vdi.app") as build:
                rc = mva.main(["--binary", binary, "--out", tmp,
                               "--icon", icon, "--version", "9.9.9"])
            self.assertEqual(rc, 0)
            build.assert_called_once_with(binary, tmp, icon, "9.9.9")
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_install_default_is_applications(self):
        # Value: protects=--install landing in /Applications rather than the
        # cwd or a temp dir; fails_when=the default is changed, which would
        # scatter bundles or write into wherever the user was standing;
        # why_new=every install test injected dest_root, so the default itself
        # was never read; seam=the module constant plus a patched install, with
        # the parameter's own default asserted to be the resolving sentinel;
        # no_claim=that /Applications is writable
        import inspect
        self.assertEqual(mva.INSTALL_ROOT, "/Applications")
        # None, not the path: a default expression is evaluated once at def
        # time, so baking the path in would let a test that patches
        # INSTALL_ROOT write to the real /Applications believing it was
        # sandboxed. install() resolves the sentinel at call time instead, which
        # the install-root test above proves end to end.
        self.assertIsNone(
            inspect.signature(mva.install).parameters["dest_root"].default)
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            with mock.patch.object(mva, "build_bundle",
                                   return_value="/x/cv4pve-vdi.app"), \
                    mock.patch.object(mva, "install",
                                      return_value="/Applications/x") as inst:
                rc = mva.main(["--binary", binary, "--out", tmp, "--install"])
            self.assertEqual(rc, 0)
            self.assertEqual(inst.call_args.kwargs.get("dest_root"), None)
            self.assertEqual(inst.call_args.args, ("/x/cv4pve-vdi.app",))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_missing_binary_flag_is_a_usage_error(self):
        # Value: protects=an omitted required flag exiting with argparse's
        # usage message rather than a TypeError from deep in the bundler;
        # fails_when=required=True is dropped; why_new=no test exercised
        # argparse's own failure path; seam=none; no_claim=argparse's wording
        with contextlib.redirect_stderr(io.StringIO()), \
                self.assertRaises(SystemExit) as ctx:
            mva.main([])
        self.assertEqual(ctx.exception.code, 2)

    def test_main_reports_bundle_path_and_zero(self):
        # Value: protects=the CLI prints the bundle path and exits 0 on
        # success, 2 on a BundleError; fails_when=the exit code or the printed
        # path regress; why_new=the script is invoked by hand; seam=build_bundle
        # and install patched; no_claim=real bundling (covered above)
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            stdout = io.StringIO()
            with mock.patch.object(mva, "build_bundle",
                                   return_value="/x/cv4pve-vdi.app"), \
                    contextlib.redirect_stdout(stdout):
                rc = mva.main(["--binary", binary, "--out", tmp])
            self.assertEqual(rc, 0)
            # The path is the CLI's whole success output; a script wrapping this
            # reads it to find the bundle, so printing nothing would break the
            # caller while still exiting 0.
            self.assertEqual(stdout.getvalue(), "/x/cv4pve-vdi.app\n")
            with mock.patch.object(
                    mva, "build_bundle",
                    side_effect=mva.BundleError("boom")):
                rc = mva.main(["--binary", binary, "--out", tmp])
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_out_that_is_already_the_install_root_does_not_self_copy(self):
        # Value: protects=`--out /Applications --install` from being reported as
        # a failure after the app is already in place; fails_when=main always
        # calls install(), which correctly refuses to copy a bundle onto itself,
        # so the run prints error: and exits 2 while a working app sits in
        # /Applications; why_new=install()'s refusal is right as a library
        # contract and wrong as a CLI verdict for work that is genuinely done;
        # seam=INSTALL_ROOT pointed at a temp dir, real build_bundle and real
        # install, no mock of either; no_claim=that the real /Applications is
        # writable or that registration happened
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            with mock.patch.object(mva, "INSTALL_ROOT", tmp), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = mva.main(["--binary", binary, "--out", tmp,
                               "--install"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isfile(
                os.path.join(tmp, "cv4pve-vdi.app", "Contents",
                             "Info.plist")))
            # And the ordinary case still copies: a --out that is not the
            # install root must end with the bundle in both places.
            other = os.path.join(tmp, "build")
            stdout = io.StringIO()
            with mock.patch.object(mva, "INSTALL_ROOT", tmp), \
                    contextlib.redirect_stdout(stdout), \
                    contextlib.redirect_stderr(io.StringIO()):
                rc = mva.main(["--binary", binary, "--out", other,
                               "--install"])
            self.assertEqual(rc, 0)
            self.assertTrue(os.path.isdir(os.path.join(other,
                                                       "cv4pve-vdi.app")),
                            "the build must still land in --out")
            # The CLI prints where it installed. That is the only assertion here
            # that says which root install() actually resolved, so it is what
            # catches a default that stops reading INSTALL_ROOT: the bundle
            # would still exist under tmp (the build put it there) while the
            # copy went somewhere else entirely.
            self.assertEqual(
                stdout.getvalue().strip(),
                os.path.join(tmp, "cv4pve-vdi.app"))
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_install_oserror_is_a_clean_exit_not_a_traceback(self):
        # Value: protects=a read-only /Applications exits 2 with one error
        # line, matching every other failure mode in this tool; fails_when=main
        # catches only BundleError and an OSError from copytree escapes as a
        # traceback; why_new=install is the step most likely to hit EACCES;
        # seam=install patched to raise; no_claim=real EACCES behavior
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            with mock.patch.object(mva, "build_bundle",
                                   return_value="/x/cv4pve-vdi.app"), \
                    mock.patch.object(mva, "install",
                                      side_effect=PermissionError(13,
                                                                  "denied")):
                rc = mva.main(["--binary", binary, "--out", tmp, "--install"])
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_interrupt_is_a_clean_exit(self):
        # Value: protects=Ctrl-C printing one line and exiting 130 rather than
        # a traceback; fails_when=KeyboardInterrupt is not caught;
        # why_new=the build is run by hand and is interruptible;
        # seam=build_bundle patched; no_claim=the rollback itself (covered
        # above)
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            with mock.patch.object(mva, "build_bundle",
                                   side_effect=KeyboardInterrupt()):
                rc = mva.main(["--binary", binary, "--out", tmp])
            self.assertEqual(rc, 130)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_existing_unwritable_out_dir_is_a_clean_exit(self):
        # Value: protects=--out naming a directory that already exists but
        # cannot be written; fails_when=makedirs(exist_ok=True) accepts it and
        # the failure surfaces later as a confusing message or a traceback;
        # why_new=the prior test pointed at a nonexistent child, so it proved
        # only that a new child could not be created; seam=real chmod, guarded
        # by a probe that the directory really is unwritable to this process;
        # no_claim=that a privileged runner is covered (the injected test below
        # is the one that always runs)
        tmp = tempfile.mkdtemp()
        ro = os.path.join(tmp, "ro")
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            os.makedirs(ro)
            os.chmod(ro, 0o500)
            self.readonly_dirs = [ro]
            # A privileged runner writes to 0500 anyway, and then the build
            # succeeds and the exit-2 assertion is wrong rather than the code.
            # Ask the filesystem whether the premise holds before relying on it.
            try:
                probe = os.path.join(ro, "probe")
                with open(probe, "w") as fh:
                    fh.write("x")
                os.unlink(probe)
                self.skipTest("runner can write to a 0500 directory, so the "
                              "unwritable-output premise cannot be created")
            except OSError:
                pass
            rc = mva.main(["--binary", binary, "--out", ro])
            os.chmod(ro, 0o700)
            self.readonly_dirs = []
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)

    def test_stage_creation_failure_is_a_clean_exit(self):
        # Value: protects=the CLI's one error: line and exit 2 when the scratch
        # directory beside the target cannot be created, whatever the reason
        # (permissions, a full disk, an immutable volume); fails_when=the
        # failure escapes as a traceback, or the tool reports success without a
        # bundle; why_new=the chmod-based test of the same path cannot run on a
        # privileged runner, and this one does not care who runs it;
        # seam=tempfile.TemporaryDirectory patched to raise PermissionError;
        # no_claim=that the real filesystem refuses the way the mock does
        tmp = tempfile.mkdtemp()
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            with mock.patch.object(
                    mva.tempfile, "TemporaryDirectory",
                    side_effect=PermissionError(13, "Permission denied")):
                rc, _, err = self._run_main(["--binary", binary, "--out", tmp])
            self.assertEqual(rc, 2)
            self.assert_one_error_line(err)
            self.assertNotIn("Traceback", err)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
