"""Tests for sync_upstream.py (the wrapped app's upstream sync).

Value: protects=the bundle is built from the release the lock names, with the
repo icon, and a download cannot replace a pinned tag silently or downgrade an
installed app; fails_when=the wrong macOS asset is chosen, a re-published tag is
accepted, a newer app is replaced by an older release, a missing install is
reported as current, a bad zip or wrong-arch Mach-O is installed, --check
writes, a rebuild drops the icon, or the wrapper's default version stops
following the lock; why_new=upstream updates were a manual download with no
record of what was installed; seam=the GitHub response, the installed bundle
and the builder are mocked, while _download, the zip, the Mach-O check, the
lock and the README edit run on the real filesystem in a temp dir; no_claim=
GitHub's availability, the upstream zip's internal layout beyond one
cv4pve-vdi executable, or that the built app launches.
"""

import contextlib
import hashlib
import io
import json
import os
import plistlib
import shutil
import stat
import struct
import tempfile
import unittest
import zipfile
from unittest import mock

import make_vdi_app as mva
import sync_upstream as sync

ARM64 = 0x0100000C
X64 = 0x01000007


def _macho(cputype, filetype=2):
    # magic, cputype, cpusubtype 0, filetype (MH_EXECUTE=2 by default)
    return (b"\xcf\xfa\xed\xfe" + struct.pack("<I", cputype)
            + struct.pack("<I", 0) + struct.pack("<I", filetype))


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

    def test_untrusted_asset_url_is_refused(self):
        # Value: protects=the release JSON from steering the download at a
        # local file, a cleartext host, another repository, or a different
        # tag or asset on an allowed host; fails_when=only scheme and host
        # are checked, or userinfo/port tricks pass; why_new=the URL was
        # treated as trusted because it came from GitHub; seam=the URL string
        # only, no network; no_claim=redirect handling, covered separately.
        good_path = ("/Corsinvest/cv4pve-vdi/releases/download/"
                     "v1.8.1/cv4pve-vdi-osx-arm64.zip")
        for url in ("file:///etc/passwd",
                    f"http://github.com{good_path}",
                    "https://evil.example/a.zip",
                    "https://github.com.evil.example/a.zip",
                    "https://github.com/other/repo/releases/download/"
                    "v1.8.1/cv4pve-vdi-osx-arm64.zip",
                    "https://github.com/Corsinvest/cv4pve-vdi/releases/"
                    "download/v9.9.9/cv4pve-vdi-osx-arm64.zip",
                    "https://github.com/Corsinvest/cv4pve-vdi/releases/"
                    "download/v1.8.1/cv4pve-vdi-osx-x64.zip",
                    f"https://user@github.com{good_path}",
                    f"https://github.com:8443{good_path}"):
            with self.subTest(url=url), \
                    self.assertRaises(sync.SyncError) as caught:
                sync._check_asset_url(url, "1.8.1",
                                      "cv4pve-vdi-osx-arm64.zip")
            self.assertIn("untrusted download URL", str(caught.exception))

    def test_github_asset_urls_are_allowed(self):
        # Value: protects=the exact asset URL for this repo and tag plus the
        # signed objects host, so the trust check cannot be satisfied by
        # refusing everything; fails_when=the exact-path rule or the signed
        # host exemption is wrong; why_new=the refusal needs its permissive
        # side pinned; seam=URL strings only; no_claim=DNS or redirects.
        sync._check_asset_url(
            "https://github.com/Corsinvest/cv4pve-vdi/releases/download/"
            "v1.8.1/cv4pve-vdi-osx-arm64.zip",
            "1.8.1", "cv4pve-vdi-osx-arm64.zip")
        sync._check_asset_url(
            "https://objects.githubusercontent.com/github-production/a.zip",
            "1.8.1", "cv4pve-vdi-osx-arm64.zip")

    def test_redirect_off_the_allowlist_is_refused(self):
        # Value: protects=every redirect hop, because the download URL check
        # alone is undone by a 302 to cleartext or an arbitrary host;
        # fails_when=the default urllib handler is used or only the first
        # URL is validated; why_new=redirects below urllib were unexamined;
        # seam=_RedirectGuard.redirect_request direct calls; no_claim=the
        # redirect responses GitHub actually sends.
        import urllib.request
        guard = sync._RedirectGuard(
            {"github.com", "objects.githubusercontent.com"})
        req = urllib.request.Request("https://github.com/a.zip")
        for newurl in ("http://github.com/a.zip",
                       "https://evil.example/a.zip",
                       "ftp://github.com/a.zip",
                       "https://user@github.com/a.zip"):
            with self.subTest(newurl=newurl), \
                    self.assertRaises(sync.SyncError):
                guard.redirect_request(req, None, 302, "Found", {}, newurl)
        allowed = guard.redirect_request(
            req, None, 302, "Found", {},
            "https://objects.githubusercontent.com/signed/a.zip")
        self.assertIsNotNone(allowed)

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

    def test_malformed_assets_are_one_error(self):
        # Value: protects=the one error-line contract for a release object
        # whose nested fields have the wrong shape; fails_when=the comprehension
        # runs on a string, a list of strings, or null and raises
        # AttributeError/TypeError, which main() does not catch; why_new=only
        # the top-level response object was type-checked; seam=_get_json
        # patched with each shape; no_claim=GitHub's real error shapes.
        for assets in ("oops", ["str"], None, {}):
            data = {"tag_name": "v1.8.1", "assets": assets}
            with self.subTest(assets=assets), \
                    mock.patch.object(sync, "_get_json", return_value=data), \
                    self.assertRaises(sync.SyncError):
                sync.latest_release()

    def test_non_numeric_tag_is_one_error(self):
        # Value: protects=the README rewrite and the plist from a prerelease or
        # four-part tag that cannot be compared or rendered; fails_when=the tag
        # is accepted as-is; why_new=only the asset names were validated;
        # seam=_get_json patched; no_claim=upstream's future tagging.
        data = {"tag_name": "v1.9.0-rc1", "assets": [
            {"name": "cv4pve-vdi-osx-arm64.zip",
             "browser_download_url": "https://github.com/a.zip"}]}
        with mock.patch.object(sync, "_get_json", return_value=data), \
                self.assertRaises(sync.SyncError) as caught:
            sync.latest_release()
        self.assertIn("dot-separated integers", str(caught.exception))
        # A trailing newline must not slip past the anchor either: re's $
        # matches before a final newline, so the check uses fullmatch.
        data["tag_name"] = "v1.9.0\n"
        with mock.patch.object(sync, "_get_json", return_value=data), \
                self.assertRaises(sync.SyncError):
            sync.latest_release()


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

    def test_no_executable_is_refused(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            _write_zip(path, "pkg/readme.txt", b"hi")
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("found 0", str(caught.exception))

    def test_two_executables_are_refused(self):
        # Value: protects=the ambiguity of a zip with more than one candidate,
        # where picking the first would be an arbitrary choice; fails_when=the
        # member filter stops counting matches; why_new=only the happy path
        # and the wrong-arch case were tested; seam=real zip with two members
        # named cv4pve-vdi; no_claim=how upstream lays out its archives.
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            with zipfile.ZipFile(path, "w") as zf:
                zf.writestr("a/cv4pve-vdi", _macho(ARM64))
                zf.writestr("b/cv4pve-vdi", _macho(ARM64))
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("found 2", str(caught.exception))

    def test_corrupt_member_is_refused(self):
        # Value: protects=the CRC check extract() runs while writing the
        # member; fails_when=a damaged member is extracted without error;
        # why_new=only the zip container's validity was tested; seam=a zip
        # with its member bytes flipped on disk; no_claim=zipfile internals
        # beyond the CRC failure it raises.
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            payload = _macho(ARM64)
            _write_zip(path, "cv4pve-vdi", payload)
            with open(path, "rb") as fh:
                raw = bytearray(fh.read())
            at = raw.index(payload)
            raw[at] ^= 0xFF
            with open(path, "wb") as fh:
                fh.write(raw)
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("Bad CRC-32", str(caught.exception))

    def test_object_file_is_refused(self):
        # Value: protects=the install from a Mach-O object or dylib with the
        # right CPU type, which is not launchable; fails_when=only magic and
        # cputype are checked; why_new=the filetype field was never read;
        # seam=real zip whose header claims MH_OBJECT; no_claim=code signing.
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            _write_zip(path, "cv4pve-vdi", _macho(ARM64, filetype=1))
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("not an executable Mach-O", str(caught.exception))

    def test_oversized_member_is_refused_before_extract(self):
        # Value: protects=the temp filesystem from a declared member far
        # larger than any release binary; fails_when=declared sizes are
        # never inspected; why_new=no size bound existed; seam=the cap
        # patched small against a real zip; no_claim=compressed-ratio bombs
        # whose declared size lies under the cap.
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            _write_zip(path, "cv4pve-vdi", _macho(ARM64))
            with mock.patch.object(sync, "_MAX_ASSET_BYTES", 4), \
                    self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("declares", str(caught.exception))

    def test_non_macho_payload_is_refused(self):
        # Value: protects=the Mach-O magic check, so a shell script or a text
        # file named cv4pve-vdi is not installed; fails_when=only cputype is
        # checked; why_new=every fixture was a well-formed Mach-O header;
        # seam=real zip with a script payload; no_claim=code signatures.
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "a.zip")
            _write_zip(path, "cv4pve-vdi", b"#!/bin/sh\necho hi\n")
            with self.assertRaises(sync.SyncError) as caught:
                sync._extract_binary(path, work, machine="arm64")
            self.assertIn("not a 64-bit Mach-O", str(caught.exception))


class FetchLockedBinaryTests(unittest.TestCase):
    # Value: protects=build.sh wraps exactly the binary the lock names, and
    # a tag or digest mismatch stops before extraction; fails_when=the tag
    # check is inverted, the digest comparison is dropped, or the cache and
    # binary layout drift from what build.sh expects; why_new=build.sh is a
    # second call site for the download sequence and shell glue gets no
    # coverage from main() tests; seam=_download is faked with a real zip,
    # the lock is a real file in a temp dir; no_claim=the network, or that
    # make_vdi_app.py accepts the extracted binary.
    URL = ("https://github.com/Corsinvest/cv4pve-vdi/releases/download/"
           "v1.8.1/cv4pve-vdi-osx-arm64.zip")

    def setUp(self):
        self.work = tempfile.TemporaryDirectory()
        self.addCleanup(self.work.cleanup)
        self.lock = os.path.join(self.work.name, "upstream.lock.json")
        self.build_dir = os.path.join(self.work.name, "build")
        self.patches = [
            mock.patch.object(sync, "LOCK", self.lock),
            mock.patch.object(sync.platform, "machine",
                              return_value="arm64"),
        ]
        for patcher in self.patches:
            patcher.start()
            self.addCleanup(patcher.stop)

    def _write_lock(self, tag="1.8.1", digest="a" * 64):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": tag,
                       "asset": "cv4pve-vdi-osx-arm64.zip",
                       "asset_sha256": digest,
                       "url": self.URL}, fh)

    def _fake_download(self, digest):
        def fake(url, dest):
            _write_zip(dest, "cv4pve-vdi", _macho(ARM64))
            return digest
        return fake

    def test_tag_mismatch_refuses_without_downloading(self):
        self._write_lock(tag="1.8.0")
        with mock.patch.object(sync, "_download") as download, \
                self.assertRaises(sync.SyncError) as caught:
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertIn("pins", str(caught.exception))
        download.assert_not_called()

    def test_digest_mismatch_refuses_before_extraction(self):
        self._write_lock(digest="a" * 64)
        with mock.patch.object(sync, "_download",
                               side_effect=self._fake_download("b" * 64)), \
                self.assertRaises(sync.SyncError) as caught:
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertIn("does not match", str(caught.exception))
        self.assertFalse(os.path.exists(
            os.path.join(self.build_dir, "binary", "cv4pve-vdi")))

    def test_missing_lock_fields_refused_without_download(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1",
                       "asset": "cv4pve-vdi-osx-arm64.zip"}, fh)
        with mock.patch.object(sync, "_download") as download, \
                self.assertRaises(sync.SyncError) as caught:
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertIn("missing asset, url, or asset_sha256",
                      str(caught.exception))
        download.assert_not_called()

    def _prepared_zip(self):
        fixture = os.path.join(self.work.name, "asset.zip")
        _write_zip(fixture, "cv4pve-vdi", _macho(ARM64))
        with open(fixture, "rb") as fh:
            return fixture, hashlib.sha256(fh.read()).hexdigest()

    def _copy_download(self, fixture, digest):
        def fake(_url, dest):
            shutil.copyfile(fixture, dest)
            return digest
        return fake

    def test_check_asset_url_called_with_lock_values(self):
        fixture, want = self._prepared_zip()
        self._write_lock(digest=want)
        with mock.patch.object(sync, "_check_asset_url") as check_url, \
                mock.patch.object(sync, "_download",
                                  side_effect=self._copy_download(fixture, want)):
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        check_url.assert_called_once_with(
            self.URL, "1.8.1", "cv4pve-vdi-osx-arm64.zip")

    def test_download_error_propagates(self):
        self._write_lock(digest="a" * 64)
        with mock.patch.object(sync, "_download",
                               side_effect=sync.SyncError("truncated")), \
                self.assertRaises(sync.SyncError) as caught:
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertIn("truncated", str(caught.exception))

    def test_traversal_asset_name_refused_before_download(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1",
                       "asset": "../../evil.zip",
                       "asset_sha256": "a" * 64,
                       "url": "https://objects.githubusercontent.com/evil.zip"},
                      fh)
        with mock.patch.object(sync, "_download") as download, \
                self.assertRaises(sync.SyncError) as caught:
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertIn("bare filename", str(caught.exception))
        download.assert_not_called()

    def test_lock_field_types_and_digest_shape_refused(self):
        cases = [
            ({"tag": "1.8.1", "asset": 123,
              "asset_sha256": "a" * 64, "url": self.URL}, "must be strings"),
            ({"tag": "1.8.1", "asset": "cv4pve-vdi-osx-arm64.zip",
              "asset_sha256": "a" * 64, "url": 123}, "must be strings"),
            ({"tag": "1.8.1", "asset": "cv4pve-vdi-osx-arm64.zip",
              "asset_sha256": "zz", "url": self.URL}, "not a SHA-256"),
        ]
        for lock_data, message in cases:
            with self.subTest(lock=lock_data):
                with open(self.lock, "w", encoding="utf-8") as fh:
                    json.dump(lock_data, fh)
                with mock.patch.object(sync, "_download") as download, \
                        self.assertRaises(sync.SyncError) as caught:
                    sync.fetch_locked_binary(self.build_dir, "1.8.1")
                self.assertIn(message, str(caught.exception))
                download.assert_not_called()

    def test_symlinked_cache_dir_refused_before_download(self):
        self._write_lock(digest="a" * 64)
        elsewhere = os.path.join(self.work.name, "elsewhere")
        os.makedirs(elsewhere)
        os.makedirs(self.build_dir, exist_ok=True)
        os.symlink(elsewhere, os.path.join(self.build_dir, "cache"))
        with mock.patch.object(sync, "_download") as download, self.assertRaises(sync.SyncError) as caught:
            sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertIn("symbolic link", str(caught.exception))
        download.assert_not_called()

    def test_happy_path_returns_extracted_binary(self):
        fixture, want = self._prepared_zip()
        self._write_lock(digest=want)
        with mock.patch.object(sync, "_download",
                               side_effect=self._copy_download(fixture, want)):
            binary = sync.fetch_locked_binary(self.build_dir, "1.8.1")
        self.assertEqual(os.path.basename(binary), "cv4pve-vdi")
        self.assertEqual(binary, os.path.join(
            self.build_dir, "binary", "cv4pve-vdi"))
        with open(binary, "rb") as fh:
            self.assertEqual(fh.read(), _macho(ARM64))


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
        self.version = os.path.join(self.work.name, "VERSION")
        with open(self.readme, "w", encoding="utf-8") as fh:
            fh.write("# x\n\n- cv4pve-vdi 1.8.0, the release whose `.vv` "
                     "writer this matches.\n")
        self.assets = {"cv4pve-vdi-osx-arm64.zip":
                       "https://github.com/Corsinvest/cv4pve-vdi/"
                       "releases/download/v1.8.1/cv4pve-vdi-osx-arm64.zip"}
        self.patches = [
            mock.patch.object(sync, "LOCK", self.lock),
            mock.patch.object(sync, "README", self.readme),
            mock.patch.object(sync, "VERSION_FILE", self.version),
            mock.patch.object(sync, "latest_release",
                              return_value=("1.8.1", self.assets)),
            mock.patch.object(sync, "installed_tag", return_value=None),
            mock.patch.object(sync, "_installed_binary_ok",
                              return_value=True),
            # The fixture assets name only the arm64 build; pinning the
            # machine keeps every MainTest hermetic on x86_64 CI runners.
            mock.patch.object(sync.platform, "machine",
                              return_value="arm64"),
            mock.patch.object(sync, "rebuild"),
        ]
        started = [patcher.start() for patcher in self.patches]
        self.rebuild = started[-1]
        self.binary_ok = started[-3]
        self.installed = started[-4]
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
        self.installed.return_value = "1.8.1"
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
        self.assertEqual(lock["binary_sha256"],
                         hashlib.sha256(_macho(ARM64)).hexdigest())
        self.rebuild.assert_called_once()
        self.assertEqual(os.path.basename(self.rebuild.call_args.args[0]),
                         "cv4pve-vdi")
        self.assertEqual(self.rebuild.call_args.args[1], "1.8.1")
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn("- cv4pve-vdi 1.8.1,", fh.read())
        with open(self.version, encoding="utf-8") as fh:
            self.assertEqual(fh.read().strip(), "1.8.1")
        self.assertIn("updated to 1.8.1", out)

    def test_upgrade_from_an_older_lock(self):
        # Value: protects=the common upgrade path, where the lock and README
        # already name an older release; fails_when="lock present" is treated
        # like "current" or the lock cannot be replaced over the old one;
        # why_new=the only install-path test started with no lock at all;
        # seam=an older lock and bullet, the rest mocked; no_claim=the
        # installer's /Applications behavior.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.0",
                       "asset": "cv4pve-vdi-osx-arm64.zip",
                       "asset_sha256": "a" * 64}, fh)
        self.installed.return_value = "1.8.1"
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run([])
        self.assertEqual(code, 0, err)
        self.rebuild.assert_called_once()
        with open(self.lock, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["tag"], "1.8.1")
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn("- cv4pve-vdi 1.8.1,", fh.read())

    def test_download_failure_records_nothing(self):
        # Value: protects=the state after a download aborts mid-update;
        # fails_when=any record is written before the payload is complete;
        # why_new=only a metadata failure was driven through main();
        # seam=_download raises after latest_release succeeds; no_claim=the
        # network's own error text.
        with mock.patch.object(sync, "_download",
                               side_effect=sync.SyncError("truncated")):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("error: truncated", err)
        self.assertFalse(os.path.exists(self.lock))
        self.assertFalse(os.path.exists(self.version))
        self.rebuild.assert_not_called()

    def test_extract_failure_records_nothing(self):
        # Value: protects=the state after a payload is not a valid zip;
        # fails_when=the lock or README are written before extraction proves
        # the payload; why_new=extraction was only tested in isolation;
        # seam=_download writes non-zip bytes; no_claim=zipfile internals.
        def fake(url, dest):
            with open(dest, "wb") as fh:
                fh.write(b"not a zip")
            return "a" * 64
        with mock.patch.object(sync, "_download", side_effect=fake):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("not a zip", err)
        self.assertFalse(os.path.exists(self.lock))
        self.rebuild.assert_not_called()

    def test_unreadable_readme_aborts_before_any_install(self):
        # Value: protects=the installed app from being replaced when the
        # README cannot even be read to validate its bullet; fails_when=the
        # bullet is checked only after the install, so a cosmetic README
        # problem strands a newer app behind an older lock; why_new=the
        # bullet check lived inside update_readme after the rebuild;
        # seam=README patched to a path that cannot be read; no_claim=the
        # write-time failure path, covered by the next test.
        with mock.patch.object(sync, "README", "/nonexistent/README.md"), \
                mock.patch.object(sync, "_download") as download, \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("cannot read README.md", err)
        download.assert_not_called()
        self.rebuild.assert_not_called()
        self.assertFalse(os.path.exists(self.lock))
        self.assertFalse(os.path.exists(self.version))

    def test_readme_write_failure_keeps_the_lock(self):
        # Value: protects=the lock naming the release actually installed when
        # the README rewrite itself fails; fails_when=the README was written
        # before the lock, leaving the app ahead of the record; why_new=the
        # record order was README then lock; seam=_replace_text raises only
        # for the README path, after the preflight read passed; no_claim=the
        # next run's reconcile, covered by test_already_current.
        self.installed.return_value = "1.8.1"
        original = sync._replace_text

        def flaky(path, text, what):
            if path == sync.README:
                raise sync.SyncError("cannot write README.md: disk full")
            return original(path, text, what)

        with mock.patch.object(sync, "_replace_text", side_effect=flaky), \
                mock.patch.object(sync, "_download",
                                  side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("disk full", err)
        with open(self.lock, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["tag"], "1.8.1")
        with open(self.version, encoding="utf-8") as fh:
            self.assertEqual(fh.read().strip(), "1.8.1")

    def test_version_write_failure_keeps_the_lock_new(self):
        # Value: protects=lock-first ordering: a VERSION write failure after a
        # successful install leaves the lock (the source of truth) naming the
        # installed release, with VERSION and README to be reconciled by the
        # next run; fails_when=VERSION was written before the lock, so the
        # failure strands the new app behind the old lock and the next run
        # reinstalls; why_new=no test drove a VERSION failure through main();
        # seam=_replace_text raises only for the VERSION path; no_claim=the
        # already-current reconcile, covered separately.
        self.installed.return_value = "1.8.1"
        original = sync._replace_text

        def flaky(path, text, what):
            if path == sync.VERSION_FILE:
                raise sync.SyncError("cannot write VERSION: disk full")
            return original(path, text, what)

        with mock.patch.object(sync, "_replace_text", side_effect=flaky), \
                mock.patch.object(sync, "_download",
                                  side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("disk full", err)
        self.rebuild.assert_called_once()
        with open(self.lock, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["tag"], "1.8.1")
        self.assertFalse(os.path.exists(self.version))
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn("- cv4pve-vdi 1.8.0,", fh.read())

    def test_lock_failure_does_not_advance_the_readme(self):
        # Value: protects=the README from naming a release the lock never
        # recorded; fails_when=the README is written before the lock, so a lock
        # failure leaves the two disagreeing; why_new=the record order was
        # README then lock; seam=write_lock patched to raise; no_claim=disk
        # error text.
        self.installed.return_value = "1.8.1"
        with mock.patch.object(sync, "write_lock",
                               side_effect=sync.SyncError("disk full")), \
                mock.patch.object(sync, "_download",
                                  side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("error: disk full", err)
        self.assertFalse(os.path.exists(self.version))
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn("- cv4pve-vdi 1.8.0,", fh.read())

    def test_republished_tag_with_a_new_digest_is_refused(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1",
                       "asset": "cv4pve-vdi-osx-arm64.zip",
                       "asset_sha256": "b" * 64}, fh)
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

    def test_a_different_asset_is_not_a_republished_tag(self):
        # Value: protects=an architecture change from being reported as a
        # re-published tag, which would wrongly blame upstream and block the
        # new machine's install; fails_when=the digest is compared without
        # checking that it belongs to the same asset; why_new=the lock stores
        # one asset but the digest check ignored which one; seam=lock names the
        # x64 asset, this run picks arm64; no_claim=multi-arch lock layout.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1", "asset": "cv4pve-vdi-osx-x64.zip",
                       "asset_sha256": "b" * 64}, fh)
        self.installed.return_value = "1.8.1"
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run(["--force"])
        self.assertEqual(code, 0, err)
        self.rebuild.assert_called_once()
        with open(self.lock, encoding="utf-8") as fh:
            lock = json.load(fh)
        self.assertEqual(lock["asset"], "cv4pve-vdi-osx-arm64.zip")

    def test_tag_only_lock_needs_force_to_reinstall(self):
        # Value: protects=a lock that names the tag without a digest from
        # silently accepting re-published bytes when the app must be
        # reinstalled; fails_when=the missing digest is treated as "no
        # comparison needed"; why_new=a tag-only lock is a valid earlier
        # state; seam=lock has no asset_sha256, download mocked; no_claim=
        # GitHub's re-publish behavior.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1", "asset": "cv4pve-vdi-osx-arm64.zip"}, fh)
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("without a digest", err)
        self.rebuild.assert_not_called()
        self.installed.return_value = "1.8.1"
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run(["--force"])
        self.assertEqual(code, 0, err)
        self.rebuild.assert_called_once()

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
        with open(self.version, "w", encoding="utf-8") as fh:
            fh.write("1.8.0\n")
        with open(self.readme, encoding="utf-8") as fh:
            readme_before = fh.read()
        with mock.patch.object(sync, "_download") as download:
            code, out, _err = self._run(["--check"])
        self.assertEqual(code, 0)
        download.assert_not_called()
        self.rebuild.assert_not_called()
        self.assertIn("upstream: 1.8.1 available", out)
        self.assertFalse(os.path.exists(self.lock))
        with open(self.readme, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), readme_before)
        with open(self.version, encoding="utf-8") as fh:
            self.assertEqual(fh.read().strip(), "1.8.0")

    def test_already_current_does_not_download(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1", "asset_sha256": "a" * 64}, fh)
        with open(self.version, "w", encoding="utf-8") as fh:
            fh.write("1.8.0\n")
        self.installed.return_value = "1.8.1"
        with mock.patch.object(sync, "_download") as download:
            code, out, _err = self._run([])
        self.assertEqual(code, 0)
        download.assert_not_called()
        self.assertIn("already at 1.8.1", out)
        self.rebuild.assert_not_called()
        # The already-current path reconciles lagging records: the setup
        # README still names 1.8.0 and VERSION was written stale above.
        with open(self.readme, encoding="utf-8") as fh:
            self.assertIn("- cv4pve-vdi 1.8.1,", fh.read())
        with open(self.version, encoding="utf-8") as fh:
            self.assertEqual(fh.read().strip(), "1.8.1")

    def test_lock_without_an_installed_app_still_installs(self):
        # Value: protects=the documented first run on a fresh clone and the
        # recovery after someone deletes the app; fails_when=the skip trusts the
        # committed lock alone, so nothing is downloaded or installed and the
        # command exits 0 claiming it is up to date; why_new=the lock is
        # committed at the latest tag, which made the skip a silent no-op;
        # seam=lock present, installed_tag reports no bundle, rebuild mocked;
        # no_claim=the installer's /Applications behavior.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1", "asset": "cv4pve-vdi-osx-arm64.zip",
                       "asset_sha256": "a" * 64}, fh)
        self.installed.side_effect = [None, None, "1.8.1"]
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, out, _err = self._run([])
        self.assertEqual(code, 0)
        self.rebuild.assert_called_once()
        self.assertIn("updated to 1.8.1", out)

    def test_older_latest_is_refused_as_a_downgrade(self):
        # Value: protects=the installed app from a hotfix published after a
        # newer release, because /releases/latest is ordered by creation time
        # rather than version; fails_when=the tag comparison is exact-match
        # only, so an older tag is downloaded and recorded as an update;
        # why_new=the update check never compared versions; seam=latest_release
        # mocked at an older tag, rebuild and download mocked; no_claim=GitHub's
        # make_latest flag.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1"}, fh)
        with mock.patch.object(sync, "latest_release",
                               return_value=("1.8.0", self.assets)), \
                mock.patch.object(sync, "_download") as download:
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("older than 1.8.1", err)
        download.assert_not_called()
        self.rebuild.assert_not_called()

    def test_downgrade_floor_uses_the_installed_tag(self):
        # Value: protects=the downgrade guard when the lock lags the app,
        # e.g. an interrupt after the install but before the lock write;
        # fails_when=only the lock tag is consulted; why_new=the floor trusted
        # the lock alone; seam=lock older than installed, latest between
        # them; no_claim=VERSION agreeing with either.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.0"}, fh)
        self.installed.return_value = "1.9.0"
        with mock.patch.object(sync, "_download") as download:
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("older than 1.9.0", err)
        download.assert_not_called()
        self.rebuild.assert_not_called()

    def test_malformed_lock_tag_is_refused(self):
        # Value: protects=the downgrade floor from being silently disabled by
        # a lock tag outside the version grammar; fails_when=an unparsable
        # tag skips the guard and the sync proceeds; why_new=the guard gated
        # on the tag matching, failing open; seam=a lock with a v-prefixed
        # tag; no_claim=how the lock got malformed.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "v1.9.0"}, fh)
        with mock.patch.object(sync, "_download") as download:
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertIn("malformed", err)
        download.assert_not_called()

    def test_two_part_tag_converges_with_the_padded_plist(self):
        # Value: protects=a two-part upstream tag from reinstalling on every
        # run, because the builder pads the plist short version to 1.9.0;
        # fails_when=installed and tag are compared as raw strings or the
        # parsed tuples are not padded; why_new=comparisons were string
        # equality and unpadded tuples; seam=latest 1.9, installed 1.9.0;
        # no_claim=the builder's padding, covered in its tests.
        assets = {"cv4pve-vdi-osx-arm64.zip":
                  "https://github.com/Corsinvest/cv4pve-vdi/releases/"
                  "download/v1.9/cv4pve-vdi-osx-arm64.zip"}
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.9"}, fh)
        self.installed.return_value = "1.9.0"
        with mock.patch.object(sync, "latest_release",
                               return_value=("1.9", assets)), \
                mock.patch.object(sync, "_download") as download:
            code, out, _err = self._run([])
        self.assertEqual(code, 0)
        download.assert_not_called()
        self.assertIn("already at 1.9", out)

    def test_concurrent_run_is_refused(self):
        # Value: protects=the transaction from a second overlapping sync
        # interleaving install and record writes; fails_when=no lock is held
        # or contention is waited out instead of failing fast; why_new=two
        # runs could previously write records naming different tags;
        # seam=the flock held by the test on the lock's directory; no_claim=
        # the lock holder's own progress.
        import fcntl
        holder = os.open(os.path.join(self.work.name, ".sync.lock"),
                         os.O_CREAT | os.O_APPEND | os.O_RDWR)
        fcntl.flock(holder, fcntl.LOCK_EX | fcntl.LOCK_NB)
        try:
            code, _out, err = self._run([])
        finally:
            os.close(holder)
        self.assertEqual(code, 2)
        self.assertIn("already in progress", err)
        self.rebuild.assert_not_called()

    def test_repackaged_zip_with_the_same_binary_is_accepted(self):
        # Value: protects=a legitimately re-packaged zip (same extracted
        # binary, new zip bytes) from permanently bricking the tag;
        # fails_when=only the zip digest is compared; why_new=the lock
        # recorded no binary digest; seam=lock pins the old zip digest and
        # the current binary digest, download returns a new zip digest with
        # the same binary; no_claim=whether upstream's repackage is benign.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1",
                       "asset": "cv4pve-vdi-osx-arm64.zip",
                       "asset_sha256": "b" * 64,
                       "binary_sha256":
                           hashlib.sha256(_macho(ARM64)).hexdigest()}, fh)
        self.installed.return_value = "1.8.1"
        with mock.patch.object(sync, "_download",
                               side_effect=self._download_writing("a" * 64)), \
                mock.patch.object(sync.platform, "machine",
                                  return_value="arm64"):
            code, _out, err = self._run(["--force"])
        self.assertEqual(code, 0, err)
        self.rebuild.assert_called_once()
        with open(self.lock, encoding="utf-8") as fh:
            self.assertEqual(json.load(fh)["asset_sha256"], "a" * 64)

    def test_check_calls_a_missing_install_available(self):
        # Value: protects=--check from reporting "current" when the lock names
        # the latest tag but the bundle is gone; fails_when=the state is derived
        # from the lock alone; why_new=the same lock-only comparison made the
        # install a no-op; seam=lock and installed_tag patched, no network;
        # no_claim=the plist's own contents.
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1"}, fh)
        code, out, _err = self._run(["--check"])
        self.assertEqual(code, 0)
        self.assertIn("available", out)
        self.assertIn("installed nothing", out)

    def test_check_reports_current_when_lock_and_app_agree(self):
        with open(self.lock, "w", encoding="utf-8") as fh:
            json.dump({"tag": "1.8.1"}, fh)
        self.installed.return_value = "1.8.1"
        code, out, _err = self._run(["--check"])
        self.assertEqual(code, 0)
        self.assertIn("current", out)

    def test_network_failure_is_one_error_line(self):
        with mock.patch.object(sync, "latest_release",
                               side_effect=sync.SyncError("offline")):
            code, out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertEqual(err.count("\n"), 1)
        self.assertTrue(err.startswith("error: offline"))

    def test_error_message_with_newlines_is_flattened(self):
        # Value: protects=the one-line contract when a remote-controlled
        # string (a zip member name or URL) carries a newline into an error
        # message; fails_when=the exception text is printed unflattened;
        # why_new=every mocked error was single-line; seam=latest_release
        # raising a two-line SyncError; no_claim=the sibling tool's format.
        with mock.patch.object(sync, "latest_release",
                               side_effect=sync.SyncError(
                                   "line one\nline two")):
            code, _out, err = self._run([])
        self.assertEqual(code, 2)
        self.assertEqual(err.count("\n"), 1)
        self.assertIn("error: line one line two", err)


class RebuildTests(unittest.TestCase):
    # Value: protects=every rebuild passing the repo icon, because upstream's
    # zip has no icon and make_vdi_app.py omits one from the bundle when not
    # given one, so a rebuild without it replaces the installed app's icon
    # with the generic one; fails_when=the --icon argument is dropped or a
    # missing icon file is ignored; why_new=the first sync dropped the icon
    # exactly this way; seam=subprocess.run patched, the icon path is real;
    # no_claim=what make_vdi_app.py does with the icon once invoked.

    def setUp(self):
        # rebuild() preflights magick for the SVG icon; these tests exercise
        # the subprocess contract, so magick presence is patched on rather
        # than inherited from the machine running the suite (CI has none).
        patcher = mock.patch.object(sync.shutil, "which",
                                    return_value="/usr/local/bin/magick")
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_rebuild_passes_icon_and_version(self):
        proc = mock.Mock(returncode=0, stdout="", stderr="")
        with mock.patch.object(sync.subprocess, "run",
                               return_value=proc) as run:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        cmd = run.call_args.args[0]
        self.assertIn("--binary", cmd)
        self.assertEqual(cmd[cmd.index("--binary") + 1], "/tmp/cv4pve-vdi")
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

    def test_rebuild_reports_the_builder_failure(self):
        # Value: protects=the one error line from a failed install; fails_when=
        # the non-zero exit is ignored or its output is dropped; why_new=the
        # success path was the only tested branch; seam=subprocess.run mocked
        # with a failing child; no_claim=make_vdi_app.py's own messages.
        proc = mock.Mock(returncode=1, stdout="", stderr="icon boom\n")
        with mock.patch.object(sync.subprocess, "run", return_value=proc), \
                self.assertRaises(sync.SyncError) as caught:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        self.assertEqual(str(caught.exception), "icon boom")

    def test_rebuild_failure_without_output_names_the_exit(self):
        proc = mock.Mock(returncode=3, stdout="", stderr="")
        with mock.patch.object(sync.subprocess, "run", return_value=proc), \
                self.assertRaises(sync.SyncError) as caught:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        self.assertIn("exited 3", str(caught.exception))

    def test_rebuild_timeout_is_one_error(self):
        # Value: protects=the sync from hanging forever on a stuck codesign or
        # iconutil; fails_when=the child runs with no timeout; why_new=no
        # failure path of the subprocess was tested; seam=subprocess.run
        # raising TimeoutExpired; no_claim=the builder's own timing.
        with mock.patch.object(sync.subprocess, "run",
                               side_effect=sync.subprocess.TimeoutExpired(
                                   "x", 900)) as run, \
                self.assertRaises(sync.SyncError) as caught:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        self.assertIn("15 minutes", str(caught.exception))
        self.assertEqual(run.call_args.kwargs.get("timeout"), 900)

    def test_rebuild_refuses_an_svg_icon_without_magick(self):
        # Value: protects=a clean Mac from downloading 175 MB and then
        # failing every rebuild because ImageMagick is absent; fails_when=
        # the icon tool is discovered only by the failing builder run;
        # why_new=the builder's magick dependency was never preflighted;
        # seam=shutil.which patched to None; no_claim=what the builder
        # needs for .icns or .png icons.
        with mock.patch.object(sync.shutil, "which", return_value=None), \
                mock.patch.object(sync.subprocess, "run") as run, \
                self.assertRaises(sync.SyncError) as caught:
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        self.assertIn("magick", str(caught.exception))
        run.assert_not_called()

    def test_rebuild_forwards_success_warnings(self):
        # Value: protects=the builder's warnings on the success path, such as a
        # quarantined binary whose first launch will be blocked; fails_when=
        # stderr is read only on failure; why_new=the success path discarded
        # the child's output; seam=subprocess.run mocked, stderr captured;
        # no_claim=which warnings the builder emits.
        proc = mock.Mock(returncode=0, stdout="", stderr="warning: quarantined\n")
        err = io.StringIO()
        with mock.patch.object(sync.subprocess, "run", return_value=proc), \
                contextlib.redirect_stderr(err):
            sync.rebuild("/tmp/cv4pve-vdi", "1.8.1")
        self.assertIn("warning: quarantined", err.getvalue())


class DownloadTests(unittest.TestCase):
    # Value: protects=the digest returned is the SHA-256 of the bytes actually
    # written to disk; fails_when=the hasher is fed different bytes than the
    # file, or the chunk loop writes without hashing; why_new=every update test
    # mocked _download, so the real hashing path had no test; seam=a file://
    # URL through urllib and a real destination file; no_claim=HTTP transport
    # behavior, which urllib owns.

    def test_returns_sha256_of_written_bytes(self):
        data = b"cv4pve" * 500000
        with tempfile.TemporaryDirectory() as work:
            src = os.path.join(work, "src.bin")
            with open(src, "wb") as fh:
                fh.write(data)
            dest = os.path.join(work, "dest.bin")
            digest = sync._download("file://" + src, dest)
            self.assertEqual(digest, hashlib.sha256(data).hexdigest())
            with open(dest, "rb") as fh:
                self.assertEqual(fh.read(), data)

    def test_download_beyond_the_cap_is_refused(self):
        # Value: protects=the temp filesystem from a response that streams
        # far beyond any release asset; fails_when=the byte count is never
        # checked; why_new=no size bound existed on the download; seam=the
        # cap patched small against a file:// download; no_claim=slow-drip
        # responses under the cap.
        with tempfile.TemporaryDirectory() as work:
            src = os.path.join(work, "src.bin")
            with open(src, "wb") as fh:
                fh.write(b"x" * 100)
            with mock.patch.object(sync, "_MAX_ASSET_BYTES", 10), \
                    self.assertRaises(sync.SyncError) as caught:
                sync._download("file://" + src, os.path.join(work, "d.bin"))
            self.assertIn("exceeds", str(caught.exception))


class AtomicWriteTests(unittest.TestCase):
    # Value: protects=tracked files from becoming owner-only after a sync;
    # fails_when=mkstemp's 0600 temp mode is published as-is by os.replace;
    # why_new=_replace_text was introduced for crash safety without a mode
    # test; seam=a real temp file with a known mode; no_claim=umask handling
    # beyond the preserved/new-file defaults.

    def test_replacement_preserves_the_existing_mode(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "README.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("old\n")
            os.chmod(path, 0o640)
            sync._replace_text(path, "new\n", "README")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o640)
            with open(path, encoding="utf-8") as fh:
                self.assertEqual(fh.read(), "new\n")

    def test_new_file_gets_a_readable_mode(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "VERSION")
            sync._replace_text(path, "1.8.1\n", "VERSION")
            self.assertEqual(stat.S_IMODE(os.stat(path).st_mode), 0o644)


class LockTests(unittest.TestCase):
    # Value: protects=a missing lock meaning "nothing wrapped yet" while a
    # corrupt one is reported as an error instead of silently treated as empty;
    # fails_when=FileNotFoundError is caught too broadly or a JSON error is
    # swallowed; why_new=read_lock was only exercised through main(), which
    # never wrote a corrupt lock; seam=temp files with LOCK patched;
    # no_claim=filesystem permissions.

    def test_missing_lock_is_empty(self):
        with tempfile.TemporaryDirectory() as work, \
                mock.patch.object(sync, "LOCK",
                                  os.path.join(work, "lock.json")):
            self.assertEqual(sync.read_lock(), {})

    def test_corrupt_lock_is_one_error(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "lock.json")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("{not json")
            with mock.patch.object(sync, "LOCK", path), \
                    self.assertRaises(sync.SyncError) as caught:
                sync.read_lock()
            self.assertIn("cannot read lock.json", str(caught.exception))


class InstalledAppTests(unittest.TestCase):
    # Value: protects=the skip decision from trusting a committed lock when no
    # app is installed; fails_when=the plist read raises, a missing bundle is
    # reported as a version, or the key is ignored; why_new=the lock was the
    # only input to "already current"; seam=real plist files in a temp dir with
    # INSTALLED_PLIST patched; no_claim=codesign or LaunchServices.

    def test_reads_the_short_version(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "Info.plist")
            with open(path, "wb") as fh:
                plistlib.dump({"CFBundleShortVersionString": "1.8.1"}, fh)
            with mock.patch.object(sync, "INSTALLED_PLIST", path):
                self.assertEqual(sync.installed_tag(), "1.8.1")

    def test_missing_bundle_is_none(self):
        with mock.patch.object(sync, "INSTALLED_PLIST", "/nonexistent/x.plist"):
            self.assertIsNone(sync.installed_tag())

    def test_corrupt_plist_is_none(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "Info.plist")
            with open(path, "wb") as fh:
                fh.write(b"not a plist")
            with mock.patch.object(sync, "INSTALLED_PLIST", path):
                self.assertIsNone(sync.installed_tag())

    def test_non_dict_plist_is_none(self):
        # Value: protects=the one-error-line contract from a plist whose
        # root is an array; fails_when=.get runs on the loaded list and
        # raises AttributeError, which main() does not catch; why_new=every
        # plist fixture was a dict; seam=a real array plist; no_claim=
        # plistlib's own parsing.
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "Info.plist")
            with open(path, "wb") as fh:
                plistlib.dump(["x"], fh)
            with mock.patch.object(sync, "INSTALLED_PLIST", path):
                self.assertIsNone(sync.installed_tag())


class InstalledBinaryTests(unittest.TestCase):
    # Value: protects=the current decision from a bundle whose plist names
    # the release but whose executable is missing, non-executable, or the
    # wrong architecture; fails_when=only the plist is trusted; why_new=the
    # plist was the only input besides the lock; seam=a temp bundle with
    # INSTALLED_APP patched and machine mocked; no_claim=the binary's
    # signature or behaviour.

    def _bundle(self, work, payload=_macho(ARM64), mode=0o755):
        app = os.path.join(work, "cv4pve-vdi.app")
        exe = os.path.join(app, "Contents", "MacOS", "cv4pve-vdi")
        os.makedirs(os.path.dirname(exe))
        with open(exe, "wb") as fh:
            fh.write(payload)
        os.chmod(exe, mode)
        return app

    def test_valid_executable_is_ok(self):
        with tempfile.TemporaryDirectory() as work:
            app = self._bundle(work)
            with mock.patch.object(sync, "INSTALLED_APP", app), \
                    mock.patch.object(sync.platform, "machine",
                                      return_value="arm64"):
                self.assertTrue(sync._installed_binary_ok())

    def test_missing_executable_is_not_ok(self):
        with tempfile.TemporaryDirectory() as work:
            app = self._bundle(work)
            os.unlink(os.path.join(app, "Contents", "MacOS", "cv4pve-vdi"))
            with mock.patch.object(sync, "INSTALLED_APP", app):
                self.assertFalse(sync._installed_binary_ok())

    def test_non_executable_is_not_ok(self):
        with tempfile.TemporaryDirectory() as work:
            app = self._bundle(work, mode=0o644)
            with mock.patch.object(sync, "INSTALLED_APP", app):
                self.assertFalse(sync._installed_binary_ok())

    def test_wrong_arch_is_not_ok(self):
        with tempfile.TemporaryDirectory() as work:
            app = self._bundle(work, payload=_macho(X64))
            with mock.patch.object(sync, "INSTALLED_APP", app), \
                    mock.patch.object(sync.platform, "machine",
                                      return_value="arm64"):
                self.assertFalse(sync._installed_binary_ok())


class ReadmeTests(unittest.TestCase):
    # Value: protects=the prose pin from being silently left behind when the
    # bullet is reworded or duplicated; fails_when=the one-bullet guard is
    # dropped and sub() updates zero or several lines; why_new=only the happy
    # path ran through main(); seam=a real temp README with README patched;
    # no_claim=the rest of the README's content.

    def test_missing_bullet_is_one_error(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "README.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("# x\n\nno requirement bullet\n")
            with mock.patch.object(sync, "README", path), \
                    self.assertRaises(sync.SyncError) as caught:
                sync.update_readme("1.8.1")
            self.assertIn("missing or duplicated", str(caught.exception))

    def test_duplicated_bullet_is_one_error(self):
        with tempfile.TemporaryDirectory() as work:
            path = os.path.join(work, "README.md")
            with open(path, "w", encoding="utf-8") as fh:
                fh.write("- cv4pve-vdi 1.8.0, a\n- cv4pve-vdi 1.8.0, b\n")
            with mock.patch.object(sync, "README", path), \
                    self.assertRaises(sync.SyncError) as caught:
                sync.update_readme("1.8.1")
            self.assertIn("missing or duplicated", str(caught.exception))


class MachineTests(unittest.TestCase):
    # Value: protects=an Apple Silicon Mac whose Python runs under Rosetta from
    # installing the Intel build; fails_when=platform.machine() is used directly
    # and reports x86_64; why_new=the override was added without a test; seam=
    # platform.machine and subprocess.run patched; no_claim=sysctl on real
    # hardware.

    def test_rosetta_reports_the_native_arch(self):
        proc = mock.Mock(returncode=0, stdout="1\n")
        with mock.patch.object(sync.platform, "machine",
                               return_value="x86_64"), \
                mock.patch.object(sync.sys, "platform", "darwin"), \
                mock.patch.object(sync.subprocess, "run",
                                  return_value=proc) as run:
            self.assertEqual(sync._machine(), "arm64")
        self.assertEqual(run.call_args.args[0][0], "/usr/sbin/sysctl")

    def test_intel_mac_stays_x64(self):
        proc = mock.Mock(returncode=1, stdout="")
        with mock.patch.object(sync.platform, "machine",
                               return_value="x86_64"), \
                mock.patch.object(sync.sys, "platform", "darwin"), \
                mock.patch.object(sync.subprocess, "run", return_value=proc):
            self.assertEqual(sync._machine(), "x86_64")

    def test_missing_sysctl_is_one_error(self):
        # Value: protects=an Apple Silicon Mac from silently installing the
        # Intel build when the arch probe cannot run; fails_when=the OSError
        # is swallowed and x86_64 is guessed; why_new=the probe failure path
        # returned the reported arch; seam=subprocess.run raising OSError;
        # no_claim=sysctl availability on a normal Mac.
        with mock.patch.object(sync.platform, "machine",
                               return_value="x86_64"), \
                mock.patch.object(sync.sys, "platform", "darwin"), \
                mock.patch.object(sync.subprocess, "run",
                                  side_effect=OSError("no sysctl")), \
                self.assertRaises(sync.SyncError) as caught:
            sync._machine()
        self.assertIn("native architecture", str(caught.exception))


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

    def test_unreadable_version_is_a_sentinel_not_an_import_crash(self):
        # Value: protects=a copied-around make_vdi_app.py from failing at
        # import when VERSION is absent; fails_when=the VERSION open is
        # unguarded, so FileNotFoundError kills even --help; why_new=the read
        # moved out of a literal; seam=an empty temp dir as __file__'s
        # directory; no_claim=the sentinel's rendering in a plist.
        with tempfile.TemporaryDirectory() as work, \
                mock.patch.object(mva, "__file__",
                                  os.path.join(work, "make_vdi_app.py")):
            self.assertEqual(mva._default_version(), "0.0.0")

    def test_non_object_lock_falls_back(self):
        # Value: protects=import from a lock containing valid non-object
        # JSON; fails_when=.get runs on a list and raises AttributeError at
        # import time; why_new=only object locks were tested; seam=temp lock
        # holding a JSON array; no_claim=the lock's other fields.
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "upstream.lock.json"), "w",
                      encoding="utf-8") as fh:
                fh.write("[]")
            with open(os.path.join(work, "VERSION"), "w",
                      encoding="utf-8") as fh:
                fh.write("1.0.0\n")
            with mock.patch.object(mva, "__file__",
                                   os.path.join(work, "make_vdi_app.py")):
                self.assertEqual(mva._default_version(), "1.0.0")

    def test_undecodable_version_is_the_sentinel(self):
        # Value: protects=import from a VERSION that is not UTF-8;
        # fails_when=UnicodeDecodeError (a ValueError) escapes the OSError
        # guard at import time; why_new=only a missing VERSION was tested;
        # seam=VERSION written as invalid UTF-8 bytes; no_claim=the
        # sentinel's rendering in a plist.
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "VERSION"), "wb") as fh:
                fh.write(b"\xff\xfe\n")
            with mock.patch.object(mva, "__file__",
                                   os.path.join(work, "make_vdi_app.py")):
                self.assertEqual(mva._default_version(), "0.0.0")

    def test_an_invalid_lock_tag_falls_back(self):
        # Value: protects=the plist from a hand-edited lock tag macOS cannot
        # read; fails_when=any non-empty lock string is returned, so a later
        # --version check fails on a flag the caller never passed; why_new=the
        # lock is user-editable; seam=temp lock with a bad tag; no_claim=
        # plistlib's own validation.
        with tempfile.TemporaryDirectory() as work:
            with open(os.path.join(work, "upstream.lock.json"), "w",
                      encoding="utf-8") as fh:
                json.dump({"tag": "v1.8.1-beta"}, fh)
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

    def test_version_matches_the_lock(self):
        # Value: protects=the repo's release number from drifting behind the
        # wrapped release when a sync bumps only the lock; fails_when=VERSION is
        # edited or a sync forgets it; why_new=VERSION and the lock carry the
        # same number with nothing tying them together; seam=the real files;
        # no_claim=which one wins when they differ, since the lock does.
        with open(sync.VERSION_FILE, encoding="utf-8") as fh:
            version = fh.read().strip()
        with open(sync.LOCK, encoding="utf-8") as fh:
            tag = json.load(fh)["tag"]
        self.assertEqual(version, tag)

    def test_the_cli_default_follows_the_lock(self):
        # Value: protects=the value the CLI actually uses, which is bound at
        # import rather than resolved at call time; fails_when=DEFAULT_VERSION
        # is re-hardcoded while the lock moves on; why_new=the helper was
        # tested directly but never the constant the parser reads; seam=the
        # real lock and the module constant; no_claim=the built plist, covered
        # by the bundle tests.
        with open(sync.LOCK, encoding="utf-8") as fh:
            tag = json.load(fh)["tag"]
        self.assertEqual(mva.DEFAULT_VERSION, tag)


if __name__ == "__main__":
    unittest.main()
