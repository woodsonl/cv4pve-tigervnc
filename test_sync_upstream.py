"""Tests for sync_upstream.py (the wrapped app's upstream sync).

Value: protects=the bundle is built from the release the lock names, with the
repo icon, and a download cannot replace a pinned tag silently; fails_when=the
wrong macOS asset is chosen, a re-published tag is accepted, a bad zip or
wrong-arch Mach-O is installed, --check writes, a rebuild drops the icon, or
the wrapper's default version stops following the lock; why_new=upstream
updates were a manual download with no record of what was installed; seam=the GitHub response, the download and the
builder are mocked, while the zip, the Mach-O check, the lock and the README
edit run on the real filesystem in a temp dir; no_claim=GitHub's availability,
the upstream zip's internal layout beyond one cv4pve-vdi executable, or that
the built app launches.
"""

import contextlib
import io
import json
import os
import struct
import tempfile
import unittest
import zipfile
from unittest import mock

import make_vdi_app as mva
import sync_upstream as sync

ARM64 = 0x0100000C
X64 = 0x01000007


def _macho(cputype):
    return b"\xcf\xfa\xed\xfe" + struct.pack("<I", cputype) + b"\x00" * 8


def _write_zip(path, member, data):
    with zipfile.ZipFile(path, "w") as zf:
        zf.writestr(member, data)


class AssetTests(unittest.TestCase):
    # Value: protects=the arm64 mac gets the arm64 asset and an Intel mac gets
    # the x64 one; fails_when=the lookup ignores the machine or accepts a
    # release that does not carry the named asset; why_new=the sync did not
    # exist; seam=asset table only, no network; no_claim=upstream's naming
    # beyond the two assets it publishes today.

    def test_picks_each_macos_arch(self):
        assets = {"cv4pve-vdi-osx-arm64.zip": "a",
                  "cv4pve-vdi-osx-x64.zip": "x",
                  "cv4pve-vdi-linux-arm64.zip": "l"}
        self.assertEqual(
            sync.pick_asset(assets, machine="arm64"),
            ("cv4pve-vdi-osx-arm64.zip", "a"))
        self.assertEqual(
            sync.pick_asset(assets, machine="x86_64"),
            ("cv4pve-vdi-osx-x64.zip", "x"))

    def test_unknown_architecture_is_one_error(self):
        with self.assertRaises(sync.SyncError) as caught:
            sync.pick_asset({}, machine="ppc")
        self.assertIn("architecture ppc", str(caught.exception))

    def test_missing_asset_is_one_error(self):
        with self.assertRaises(sync.SyncError) as caught:
            sync.pick_asset({}, machine="arm64")
        self.assertIn("cv4pve-vdi-osx-arm64.zip", str(caught.exception))

    def test_non_object_release_response_is_one_error(self):
        # Value: protects=the one error-line contract when the API answers
        # with valid JSON that is not an object (a proxy error page, a rate
        # limit wrapper); fails_when=data.get() runs on a list and raises
        # AttributeError, which main() does not catch; why_new=every mocked
        # response was a dict; seam=_get_json patched; no_claim=GitHub's real
        # error shapes.
        with mock.patch.object(sync, "_get_json", return_value=[]), \
                self.assertRaises(sync.SyncError) as caught:
            sync.latest_release()
        self.assertIn("not a JSON object", str(caught.exception))


class ExtractTests(unittest.TestCase):
    # Value: protects=only a thin 64-bit Mach-O of this machine's arch reaches
    # the builder; fails_when=the zip is corrupt, holds no unique cv4pve-vdi,
    # or holds a binary for the wrong architecture; why_new=the manual update
    # never checked what was inside the zip; seam=real zip files in a temp
    # dir; no_claim=codesign or notarization, only the header.

    def test_extracts_matching_macho(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            _write_zip(path, "pkg/cv4pve-vdi", _macho(ARM64))
            out = sync._extract_binary(path, work, machine="arm64")
            self.assertEqual(os.path.basename(out), "cv4pve-vdi")
            self.assertTrue(os.access(out, os.X_OK))

    def test_wrong_arch_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            _write_zip(path, "cv4pve-vdi", _macho(X64))
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("architecture (arm64)", str(caught.exception))

    def test_non_zip_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            with open(path, "wb") as fh:
                fh.write(b"not a zip")
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("not a zip", str(caught.exception))


class MainTests(unittest.TestCase):
    # Value: protects=the update path writes the lock and README only after a
    # successful rebuild, refuses a re-published tag, and --check changes
    # nothing; fails_when=the lock is written before the build, a digest
    # change is ignored, or --check downloads; why_new=the update was manual;
    # seam=latest_release, _download and rebuild are mocked, the lock/README
    # are real files in a temp dir; no_claim=the installer's behavior in
    # /Applications, which rebuild() delegates to make_vdi_app.py.

    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.lock = os.path.join(self.work.name, "upstream.lock.json")
        self.readme = os.path.join(self.work.name, "README.md")
        with open(self.readme, "w", encoding="utf-8") as fh:
            fh.write("# x\n\n- cv4pve-vdi 1.8.0, the release whose `.vv` "
                     "writer this matches.\n")
        self.assets = {"cv4pve-vdi-osx-arm64.zip": "https://example/a.zip"}
        self.patches = [
            mock.patch.object(sync, "LOCK", self.lock),
            mock.patch.object(sync, "README", self.readme),
            mock.patch.object(sync, "latest_release",
                              return_value=("1.8.1", self.assets)),
            mock.patch.object(sync, "rebuild"),
        ]
        started = [patcher.start() for patcher in self.patches]
        self.rebuild = started[-1]
        self.addCleanup(lambda: [p.stop() for p in self.patches])

    def _download_writing(self, digest, cputype=ARM64):
        def fake(url, dest):
            _write_zip(dest, "cv4pve-vdi", _macho(cputype))
            return digest
        return fake

    def _run(self, argv):
        out, err = io.StringIO(), io.StringIO()
        with contextlib.redirect_stdout(out), \
                contextlib.redirect_stderr(err):
            code = sync.main(argv)
        return code, out.getvalue(), err.getvalue()

    def test_new_tag_records_lock_and_rebuilds(self):
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, out, _err = self._run([])
        self.assertEqual(code, 0)
        with open(self.lock, encoding="utf-8") as fh:
            lock = json.load(fh)
        self.assertEqual(lock["tag"], "1.8.1")
        self.assertEqual(lock["asset_sha256"], "a" * 64)
        self.rebuild.assert_called_once()
        self.assertEqual(self.rebuild.call_args.args[1], "1.8.1")
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn("- cv4pve-vdi 1.8.1,", fh.read())
        self.assertIn("updated to 1.8.1", out)

    def test_republished_tag_with_a_new_digest_is_refused(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1", "asset_sha256": "b" * 64}, fh)
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run(["--force"])
        self.assertEqual(code, 2)
        self.assertTrue(err.startswith("error: "))
        self.rebuild.assert_not_called()
        with open(self.lock, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["asset_sha256"], "b" * 64)

    def test_failed_rebuild_records_nothing(self):
        # Value: protects=the lock and README staying on the release that is
        # actually installed when the rebuild fails; fails_when=the record is
        # written before the build, so a failed install is recorded as current
        # and --check stops offering the retry; why_new=the lock-before-build
        # ordering had no test; seam=rebuild patched to raise after download;
        # no_claim=make_vdi_app.py's own rollback, covered in its tests.
        with open(self.readme, encoding="utf-8") as fh:
            original_readme = fh.read()
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"), \
                mock.patch.object(sync, "rebuild",
                                  side_effect=sync.SyncError("build failed")):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("error: build failed", err)
        self.assertFalse(os.path.exists(self.lock))
        with open(self.readme, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), original_readme)

    def test_check_writes_nothing(self):
        with mock.patch.object(sync, "_download") as download:
            code, out, _err = self._run(["--check"])
        self.assertEqual(code, 0)
        download.assert_not_called()
        self.assertIn("upstream: 1.8.1 available", out)
        self.assertFalse(os.path.exists(self.lock))

    def test_already_current_does_not_download(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1", "asset_sha256": "a" * 64}, fh)
        with mock.patch.object(sync, "_download") as download:
            code, out, _err = self._run([])
        self.assertEqual(code, 0)
        download.assert_not_called()
        self.assertIn("already at 1.8.1", out)
        self.rebuild.assert_not_called()

    def test_network_failure_is_one_error_line(self):
        with mock.patch.object(sync, "latest_release",
                               side_effect=sync.SyncError("offline")):
            code, out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertEqual(err.count("\n"), 1)
        self.assertTrue(err.startswith("error: offline"))


class RebuildTests(unittest.TestCase):
    # Value: protects=every rebuild passing the repo icon, because upstream's
    # zip has no icon and make_vdi_app.py omits one from the bundle when not
    # given one, so a rebuild without it replaces the installed app's icon
    # with the generic one; fails_when=the --icon argument is dropped or a
    # missing icon file is ignored; why_new=the first sync dropped the icon
    # exactly this way; seam=subprocess.run patched, the icon path is real;
    # no_claim=what make_vdi_app.py does with the icon once invoked.

    def test_rebuild_passes_icon_and_version(self):
        proc = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(sync.subprocess, "run",
                               return_value=proc) as run:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        cmd = run.call_args.args[0]
        self.assertIn("--icon", cmd)
        self.assertEqual(cmd[cmd.index("--icon") + 1], sync.ICON)
        self.assertEqual(cmd[cmd.index("--version") + 1], "1.8.1")
        self.assertIn("--install", cmd)
        self.assertTrue(os.path.isfile(sync.ICON))

    def test_rebuild_refuses_a_missing_icon(self):
        with mock.patch.object(sync, "ICON", "/nonexistent/icon.svg"), \
                self.assertRaises(sync.SyncError) as caught:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        self.assertIn("icon is missing", str(caught.exception))


class DefaultVersionTests(unittest.TestCase):
    # Value: protects=the bundle's Finder version follows the release the lock
    # names, with VERSION as the fallback before the first sync;
    # fails_when=the plist goes back to a hardcoded value or reads the wrong
    # file; why_new=DEFAULT_VERSION was a literal; seam=temp dir with
    # upstream.lock.json and VERSION, __file__ patched; no_claim=plistlib's
    # rendering, covered by the bundle tests.

    def test_lock_wins(self):
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "upstream.lock.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"tag": "9.9.9"}, fh)
            with open(os.path.join(work, "VERSION"), "w",
                      encoding="utf-8") as fh:
                fh.write("1.0.0\n")
            with mock.patch.object(mva, "__file__",
                                   os.path.join(work, "make_vdi_app.py")):
                self.assertEqual(mva._default_version(), "9.9.9")

    def test_version_is_the_fallback(self):
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "VERSION"), "w",
                      encoding="utf-8") as fh:
                fh.write("1.0.0\n")
            with mock.patch.object(mva, "__file__",
                                   os.path.join(work, "make_vdi_app.py")):
                self.assertEqual(mva._default_version(), "1.0.0")


class RepoStateTests(unittest.TestCase):
    # Value: protects=the README's requirement bullet names the release the
    # lock actually wrapped; fails_when=the sync updates the lock but leaves
    # the prose on an older tag (or the lock is hand-edited); why_new=the pin
    # used to live only in prose, so it could not drift-check; seam=the real
    # README and upstream.lock.json in the repo; no_claim=the binary's
    # internal version.

    def test_readme_bullet_matches_the_lock(self):
        with open(sync.LOCK, encoding="utf-8") as fh:
            tag = json.load(fh)["tag"]
        with open(sync.README, encoding="utf-8") as fh:
            readme = fh.read()
        self.assertIn(f"- cv4pve-vdi {tag},", readme)

    def test_icon_is_present_and_an_svg(self):
        with open(sync.ICON, encoding="utf-8") as fh:
            head = fh.read(200).lstrip()
        self.assertTrue(head.startswith("<svg"), head[:40])


if __name__ == "__main__":
    unittest.main()
