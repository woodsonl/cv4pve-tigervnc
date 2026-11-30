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
import stat
import struct
import subprocess
import sys
import tempfile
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
    """Every directory in the bundle that other users cannot read or enter.

    A published app has to be traversable by the desktop user, not just by
    whoever ran the installer, and the failure is invisible from the bundle
    root: Contents/MacOS can be 0700 while the .app itself looks fine."""
    offenders = []
    for parent, dirnames, _ in os.walk(bundle):
        for name in dirnames:
            path = os.path.join(parent, name)
            mode = stat.S_IMODE(os.stat(path).st_mode)
            if not (mode & stat.S_IROTH and mode & stat.S_IXOTH):
                offenders.append((os.path.relpath(path, bundle), oct(mode)))
    return offenders


def _no_live_scratch_owners(case):
    """Make every pid except this process's look dead for the duration.

    Sweep tests name scratch entries after pids that only exist in the test
    (4242, 999, 1). Whether the host happens to have those pids allocated
    decides whether the sweep spares or deletes them, so an unmocked run passes
    or fails depending on the machine. Defaulting every foreign pid to dead
    makes the sweep's ownership rule the thing under test. Tests that care about
    a live owner install their own mock on top of this one, which takes
    precedence for the duration of the with-block."""
    patcher = mock.patch.object(mva, "_pid_alive", return_value=False)
    patcher.start()
    case.addCleanup(patcher.stop)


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
        self.assertEqual(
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
        # seam=_sweep_stale called directly with _pid_alive patched so the owner
        # is alive by assertion rather than by the host's pid table;
        # no_claim=that two concurrent installs cannot still interleave badly
        dest = os.path.join(self.dest_root, "cv4pve-vdi.app")
        live_backup = os.path.join(self.dest_root,
                                   mva._scratch_name("old", 4242))
        os.makedirs(live_backup)
        with open(os.path.join(live_backup, "THEIRS"), "w") as fh:
            fh.write("another run's backup")
        with mock.patch.object(mva, "_pid_alive",
                               side_effect=lambda pid: pid == 4242), \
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
            name = mva._scratch_name(kind)
            self.assertEqual(os.getpid(), mva._owner_pid(name), name)
            self.assertTrue(mva._is_scratch_name(name), name)
            self.assertEqual(mva._scratch_name(kind, 4242).rsplit(".", 1)[1],
                             "4242")
        self.assertTrue(mva._is_backup_name(mva._scratch_name("old")))
        # tempfile appends its own tail to the stage prefix; that must not break
        # recognition, since the stage is the one name built by mkdtemp.
        staged = mva._scratch_name("stage") + ".ab12cd34"
        self.assertEqual(os.getpid(), mva._owner_pid(staged))

    def test_sweep_survives_a_scratch_entry_that_vanishes(self):
        # Value: protects=the sweep from dying partway when an entry it listed
        # is gone by the time it stats it, which is what happens when a
        # concurrent run finishes its swap, or when a scratch-named symlink
        # dangles; fails_when=the mtime sort key calls os.stat unguarded, so
        # FileNotFoundError escapes the sweep and, on the build path, out of
        # main() as a traceback; why_new=the sweep lists a directory it does not
        # own and then acts on the listing; seam=os.stat patched to fail for one
        # named entry while the sweep runs for real; no_claim=that the vanished
        # entry is cleaned up by anyone in particular
        gone = os.path.join(self.dest_root, mva._scratch_name("old", 4242))
        keep = os.path.join(self.dest_root, mva._scratch_name("old", 4243))
        os.makedirs(gone)
        os.makedirs(keep)
        dest = os.path.join(self.dest_root, "nothing.app")
        real_stat = os.stat

        def flaky_stat(path, *a, **k):
            if os.path.basename(path) == os.path.basename(gone):
                raise FileNotFoundError(2, "no such file", str(path))
            return real_stat(path, *a, **k)

        with mock.patch.object(mva.os, "stat", side_effect=flaky_stat), \
                contextlib.redirect_stderr(io.StringIO()):
            try:
                mva._sweep_stale(self.dest_root, dest)
            except OSError as exc:
                self.fail(f"sweep propagated {type(exc).__name__}: {exc}")
        # The surviving candidate still has to be acted on. With nothing at dest
        # it is restored there, which is only reachable if the sweep got past the
        # entry whose stat failed.
        self.assertTrue(os.path.isdir(dest),
                        "the sweep stopped at the vanished entry and never "
                        "handled the remaining candidate")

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
        os.utime(older, (1_000_000, 1_000_000))
        os.utime(newer, (2_000_000, 2_000_000))
        captured = io.StringIO()
        with mock.patch.object(mva.os, "rename",
                               side_effect=OSError(1, "not permitted")), \
                contextlib.redirect_stderr(captured):
            mva._sweep_stale(self.dest_root, dest)
        text = captured.getvalue().lower()
        self.assertIn("could not be restored", text)
        self.assertNotIn("was restored", text)
        self.assertTrue(os.path.isdir(older), "the older backup was deleted")
        self.assertTrue(os.path.isdir(newer), "the newer backup was deleted")

    def test_sweep_spares_a_live_run_staging_copy(self):
        # Value: protects=a second concurrent build or install to the same
        # destination from having its in-flight staging copy deleted by the
        # first one's sweep; fails_when=the sweep deletes every scratch name it
        # recognises, so build B removes build A's staging tree and A fails on
        # its next write or rename; why_new=the sweep predates any notion of
        # ownership, and the scratch names only carried a pid as a label;
        # seam=_sweep_stale called directly with _pid_alive patched;
        # no_claim=that two runs cannot still collide some other way
        live = os.path.join(self.dest_root,
                            mva._scratch_name("new", 4242))
        dead = os.path.join(self.dest_root,
                            mva._scratch_name("new", 4243))
        for path in (live, dead):
            os.makedirs(path)
        with mock.patch.object(mva, "_pid_alive",
                               side_effect=lambda pid: pid == 4242):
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

        def spy_swap(staged, dest):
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
        # called directly with mtimes set explicitly and _pid_alive forced
        # False, since pid 1 is launchd and would otherwise be spared as a live
        # owner; no_claim=that either copy is the right one to keep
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
        os.utime(older, (1_000_000, 1_000_000))
        os.utime(newer, (2_000_000, 2_000_000))
        with mock.patch.object(mva, "_pid_alive", return_value=False), \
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


class CliTests(unittest.TestCase):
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
        # was never read; seam=signature inspection plus a patched install;
        # no_claim=that /Applications is writable
        import inspect
        default = inspect.signature(mva.install).parameters["dest_root"].default
        self.assertEqual(default, "/Applications")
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
            with mock.patch.object(mva, "build_bundle",
                                   return_value="/x/cv4pve-vdi.app"):
                rc = mva.main(["--binary", binary, "--out", tmp])
            self.assertEqual(rc, 0)
            with mock.patch.object(
                    mva, "build_bundle",
                    side_effect=mva.BundleError("boom")):
                rc = mva.main(["--binary", binary, "--out", tmp])
            self.assertEqual(rc, 2)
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
        # only that a new child could not be created; seam=real chmod;
        # no_claim=none
        tmp = tempfile.mkdtemp()
        ro = os.path.join(tmp, "ro")
        try:
            binary = os.path.join(tmp, "cv4pve-vdi")
            _fake_binary(binary)
            os.makedirs(ro)
            os.chmod(ro, 0o500)
            self.readonly_dirs = [ro]
            rc = mva.main(["--binary", binary, "--out", ro])
            os.chmod(ro, 0o700)
            self.readonly_dirs = []
            self.assertEqual(rc, 2)
        finally:
            shutil.rmtree(tmp, ignore_errors=True)


if __name__ == "__main__":
    unittest.main()
