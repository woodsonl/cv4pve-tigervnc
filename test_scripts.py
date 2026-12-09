"""Tests for build.sh, install.sh, and release.sh.

The scripts are thin wrappers over the tested Python tools. These tests pin
the contracts the release path depends on: a real override build whose
manifest matches its artifact and checkout, the pinned-path shell glue
against a stub sync_upstream, install refusals and the happy path against a
disposable INSTALL_DIR, and the release dry run and publish against a stub
gh with a local bare origin.
"""

import fcntl
import hashlib
import os
import plistlib
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
SCRIPTS = ("build.sh", "install.sh", "release.sh")
MANIFEST_FIELDS = ("artifact", "version", "sha256", "source_commit",
                   "source_dirty", "source")

DARWIN = sys.platform == "darwin"
HAVE_BASH = shutil.which("bash") is not None
HAVE_CC = shutil.which("cc") is not None
HAVE_MAGICK = shutil.which("magick") is not None
BASH_BIN = "/bin/bash" if DARWIN and os.path.exists("/bin/bash") else "bash"


def _run(argv, cwd, env=None):
    full_env = dict(os.environ)
    if env:
        full_env.update(env)
    return subprocess.run(
        argv, cwd=cwd, env=full_env, capture_output=True, text=True,
        check=False)


def _must(argv, cwd, env=None):
    proc = _run(argv, cwd, env)
    if proc.returncode != 0:
        raise AssertionError(f"{argv} failed: {proc.stderr}")
    return proc


def _git_env():
    return {
        "GIT_AUTHOR_NAME": "Scripts Test",
        "GIT_AUTHOR_EMAIL": "scripts-test@example.invalid",
        "GIT_COMMITTER_NAME": "Scripts Test",
        "GIT_COMMITTER_EMAIL": "scripts-test@example.invalid",
    }


def _temp_checkout(testcase, names):
    """A throwaway git repo holding copies of the named repo files, committed."""
    tmp = tempfile.mkdtemp(prefix="cv4pve-scripts-test-")
    testcase.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
    for name in names:
        shutil.copy2(os.path.join(HERE, name), os.path.join(tmp, name))

    def git(*args):
        _must(["git", *args], tmp, _git_env())

    git("init", "-q")
    git("add", "-A")
    git("commit", "-q", "-m", "test fixture")
    head = _run(["git", "rev-parse", "HEAD"], tmp).stdout.strip()
    return tmp, head


def _manifest_fields(path):
    fields = {}
    with open(path, encoding="utf-8") as fh:
        for line in fh:
            key, _, value = line.partition("=")
            fields[key.strip()] = value.strip()
    return fields


def _write_manifest(path, fields):
    with open(path, "w", encoding="utf-8") as fh:
        for key in MANIFEST_FIELDS:
            if key in fields:
                fh.write(f"{key}={fields[key]}\n")


def _version():
    with open(os.path.join(HERE, "VERSION"), encoding="utf-8") as fh:
        return fh.read().strip()


def _compile_fixture(testcase):
    """A tiny user-owned Mach-O in a temp dir, as the override binary."""
    tmp = tempfile.mkdtemp(prefix="cv4pve-fixture-")
    testcase.addCleanup(shutil.rmtree, tmp, ignore_errors=True)
    dest = os.path.join(tmp, "fixture-bin")
    proc = subprocess.run(
        ["cc", "-x", "c", "-", "-o", dest],
        input="int main(void) { return 0; }\n",
        capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        raise AssertionError(f"cc fixture build failed: {proc.stderr}")
    return dest


def _build_override(testcase, checkout, binary):
    """Run build.sh in checkout with an override binary; return (build_dir, fields)."""
    build_dir = tempfile.mkdtemp(prefix="cv4pve-build-")
    testcase.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
    proc = _run(
        [os.path.join(checkout, "build.sh")], checkout,
        {"BUILD_DIR": build_dir, "CV4PVE_VDI_BINARY": binary})
    if proc.returncode != 0:
        raise AssertionError(f"build.sh failed: {proc.stderr}{proc.stdout}")
    return build_dir, _manifest_fields(os.path.join(build_dir, "release-manifest"))


def _build_pinned(testcase, checkout, fixture):
    """Run build.sh pinned path with a stub sync_upstream.fetch_locked_binary.

    The stub module is committed into the checkout first, so the tree is
    clean and HEAD is the stub commit the manifest must name.
    """
    stub_module = (
        "import os, shutil\n"
        "def fetch_locked_binary(build_dir, version):\n"
        "    with open(os.environ['STUB_SYNC_CALLS'], 'a') as fh:\n"
        "        fh.write(f'{build_dir} {version}\\n')\n"
        "    out = os.path.join(build_dir, 'binary')\n"
        "    os.makedirs(out, exist_ok=True)\n"
        "    dest = os.path.join(out, 'cv4pve-vdi')\n"
        "    shutil.copy2(os.environ['STUB_FIXTURE'], dest)\n"
        "    os.chmod(dest, 0o755)\n"
        "    return dest\n")
    with open(os.path.join(checkout, "sync_upstream.py"), "w",
              encoding="utf-8") as fh:
        fh.write(stub_module)
    dirty = _run(["git", "status", "--porcelain", "--", "sync_upstream.py"],
                 checkout).stdout.strip()
    if dirty:
        _must(["git", "add", "-A"], checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "stub sync"], checkout, _git_env())
    head = _run(["git", "rev-parse", "HEAD"], checkout).stdout.strip()
    build_dir = tempfile.mkdtemp(prefix="cv4pve-build-")
    testcase.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
    calls = os.path.join(build_dir, "sync-calls.txt")
    proc = _run([os.path.join(checkout, "build.sh")], checkout, {
        "BUILD_DIR": build_dir,
        "STUB_SYNC_CALLS": calls,
        "STUB_FIXTURE": fixture,
    })
    if proc.returncode != 0:
        raise AssertionError(f"pinned build.sh failed: {proc.stderr}{proc.stdout}")
    return build_dir, _manifest_fields(
        os.path.join(build_dir, "release-manifest")), head


def _copy_build(testcase, build_dir):
    copied = tempfile.mkdtemp(prefix="cv4pve-build-copy-")
    testcase.addCleanup(shutil.rmtree, copied, ignore_errors=True)
    shutil.rmtree(copied)
    shutil.copytree(build_dir, copied)
    return copied


def _write_stub(directory, name, body):
    path = os.path.join(directory, name)
    with open(path, "w", encoding="utf-8") as fh:
        fh.write(body)
    os.chmod(path, 0o755)
    return path


def _rezip_with_plist_edit(testcase, build_dir, fields, key, value):
    """Rebuild the artifact zip with one Info.plist key changed; fix the manifest sha."""
    work = tempfile.mkdtemp(prefix="cv4pve-rezip-")
    testcase.addCleanup(shutil.rmtree, work, ignore_errors=True)
    artifact = os.path.join(build_dir, fields["artifact"])
    _must(["ditto", "-x", "-k", artifact, work], build_dir)
    plist_path = os.path.join(work, "cv4pve-vdi.app", "Contents", "Info.plist")
    _must(["/usr/libexec/PlistBuddy", "-c", f"Set :{key} {value}", plist_path],
          build_dir)
    os.unlink(artifact)
    _must(["ditto", "-c", "-k", "--sequesterRsrc", "--keepParent",
           os.path.join(work, "cv4pve-vdi.app"), artifact], build_dir)
    with open(artifact, "rb") as fh:
        fields["sha256"] = hashlib.sha256(fh.read()).hexdigest()
    _write_manifest(os.path.join(build_dir, "release-manifest"), fields)
    return build_dir


GH_STUB = """#!/usr/bin/env python3
import json
import os
import sys

args = sys.argv[1:]
calls = os.environ.get("STUB_CALLS", "")
if calls:
    with open(calls, "a", encoding="utf-8") as fh:
        fh.write(" ".join(args) + "\\n")
joined = " ".join(args)
if args[:2] == ["repo", "view"]:
    if os.environ.get("STUB_REPO_FAIL"):
        sys.stderr.write("not a github repository\\n")
        sys.exit(1)
    print(os.environ.get("STUB_REPO", "woodsonl/cv4pve-tigervnc"))
    sys.exit(0)
if args[:2] == ["auth", "status"]:
    if os.environ.get("STUB_AUTH_FAIL"):
        sys.stderr.write("HTTP 401 Unauthorized\\n")
        sys.exit(1)
    sys.exit(0)
if args[:1] == ["api"]:
    if "ref/heads/" in joined:
        if os.environ.get("STUB_HEADS_ERROR"):
            sys.stderr.write(os.environ["STUB_HEADS_ERROR"] + "\\n")
            sys.exit(1)
        print(os.environ.get("STUB_HEAD_SHA", ""))
        sys.exit(0)
    if "ref/tags/" in joined:
        if os.environ.get("STUB_TAG_ERROR"):
            sys.stderr.write(os.environ["STUB_TAG_ERROR"] + "\\n")
            sys.exit(1)
        if os.environ.get("STUB_TAG_ANNOTATED"):
            print("tag\\tdeadbeefdeadbeefdeadbeefdeadbeefdeadbeef")
            sys.exit(0)
        if os.environ.get("STUB_TAG_SHA"):
            print("commit\\t" + os.environ["STUB_TAG_SHA"])
            sys.exit(0)
        sys.stderr.write("HTTP 404 Not Found\\n")
        sys.exit(1)
    if "/git/tags/" in joined:
        print("commit\\t" + os.environ.get("STUB_HEAD_SHA", ""))
        sys.exit(0)
if args[:2] == ["release", "view"]:
    if os.environ.get("STUB_RELEASE_ERROR"):
        sys.stderr.write(os.environ["STUB_RELEASE_ERROR"] + "\\n")
        sys.exit(1)
    if os.environ.get("STUB_RELEASE_EXISTS"):
        name = os.environ.get("STUB_ASSET_NAME", "")
        assets = [{"name": name}] if name else []
        draft = bool(os.environ.get("STUB_RELEASE_DRAFT"))
        prerelease = bool(os.environ.get("STUB_RELEASE_PRERELEASE"))
        if "@tsv" in joined:
            print(f"{str(draft).lower()}\\t{str(prerelease).lower()}\\t{name}")
        else:
            print(json.dumps({
                "assets": assets,
                "isDraft": draft,
                "isPrerelease": prerelease,
            }))
        sys.exit(0)
    sys.stderr.write("HTTP 404 Not Found\\n")
    sys.exit(1)
if args[:2] == ["release", "create"]:
    notes = os.environ.get("STUB_NOTES", "")
    if notes and "--notes-file" in args:
        src = args[args.index("--notes-file") + 1]
        with open(src, encoding="utf-8") as fh:
            data = fh.read()
        with open(notes, "w", encoding="utf-8") as fh:
            fh.write(data)
    if os.environ.get("STUB_CREATE_FAIL"):
        sys.stderr.write("HTTP 500 boom\\n")
        sys.exit(1)
    sys.exit(0)
if args[:2] == ["release", "upload"]:
    if os.environ.get("STUB_UPLOAD_FAIL"):
        sys.stderr.write("HTTP 500 boom\\n")
        sys.exit(1)
    sys.exit(0)
sys.stderr.write(f"stub gh: unhandled {args}\\n")
sys.exit(1)
"""


def _gh_stub_env(testcase, extra=None):
    stub_dir = tempfile.mkdtemp(prefix="cv4pve-gh-stub-")
    testcase.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
    _write_stub(stub_dir, "gh", GH_STUB)
    env = {
        "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        "STUB_CALLS": os.path.join(stub_dir, "calls.txt"),
        "STUB_NOTES": os.path.join(stub_dir, "notes.txt"),
    }
    if extra:
        env.update(extra)
    return env


def _stub_calls(env):
    path = env.get("STUB_CALLS", "")
    if not path or not os.path.exists(path):
        return ""
    with open(path, encoding="utf-8") as fh:
        return fh.read()


class ScriptSyntaxTests(unittest.TestCase):
    @unittest.skipUnless(HAVE_BASH or DARWIN, "bash not available")
    def test_scripts_parse_under_shebang_bash(self):
        for name in SCRIPTS:
            proc = _run([BASH_BIN, "-n", os.path.join(HERE, name)], HERE)
            self.assertEqual(
                proc.returncode, 0, f"{name}: {proc.stderr} {proc.stdout}")


@unittest.skipUnless(DARWIN, "bundle build is macOS-only")
@unittest.skipUnless(HAVE_CC, "cc not available for the fixture binary")
@unittest.skipUnless(HAVE_MAGICK, "icon.svg needs ImageMagick")
class BuildOverrideTests(unittest.TestCase):
    def _checkout(self):
        return _temp_checkout(self, [
            "build.sh", "make_vdi_app.py", "sync_upstream.py", "icon.svg",
            "VERSION", ".gitignore"])

    def test_override_build_manifest_matches_checkout_and_artifact(self):
        checkout, head = self._checkout()
        fixture = _compile_fixture(self)
        build_dir, manifest = _build_override(self, checkout, fixture)
        version = _version()

        self.assertEqual(manifest["source_commit"], head)
        self.assertEqual(manifest["source_dirty"], "0")
        self.assertEqual(manifest["artifact"], f"cv4pve-vdi-{version}.zip")
        with open(fixture, "rb") as fh:
            fixture_sha = hashlib.sha256(fh.read()).hexdigest()
        self.assertEqual(manifest["source"], f"override:{fixture_sha}")

        bundle = os.path.join(build_dir, "cv4pve-vdi.app")
        with open(os.path.join(bundle, "Contents", "Info.plist"), "rb") as fh:
            plist = plistlib.load(fh)
        self.assertEqual(plist["CFBundleName"], "cv4pve-vdi")
        self.assertEqual(plist["CFBundleShortVersionString"], version)
        artifact = os.path.join(build_dir, manifest["artifact"])
        with open(artifact, "rb") as fh:
            self.assertEqual(hashlib.sha256(fh.read()).hexdigest(),
                             manifest["sha256"])
        verify = _run(["codesign", "--verify", "--deep", "--strict", bundle],
                      checkout)
        self.assertEqual(verify.returncode, 0, verify.stderr)

    def test_dirty_tree_build_records_dirty_flag(self):
        checkout, head = self._checkout()
        fixture = _compile_fixture(self)
        with open(os.path.join(checkout, "build.sh"), "a",
                  encoding="utf-8") as fh:
            fh.write("\n# dirty marker\n")
        _dir, manifest = _build_override(self, checkout, fixture)
        self.assertEqual(manifest["source_commit"], head)
        self.assertEqual(manifest["source_dirty"], "1")

    def test_relative_override_path_resolves_against_checkout(self):
        checkout, _head = self._checkout()
        fixture = _compile_fixture(self)
        shutil.copy2(fixture, os.path.join(checkout, "fixture-bin"))
        with open(os.path.join(checkout, ".gitignore"), "a",
                  encoding="utf-8") as fh:
            fh.write("fixture-bin\n")
        _must(["git", "add", "-A"], checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "fixture"], checkout, _git_env())
        _dir, manifest = _build_override(self, checkout, "fixture-bin")
        self.assertEqual(manifest["source_dirty"], "0")


    def test_codesign_verify_failure_leaves_no_artifact(self):
        checkout, _head = self._checkout()
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-codesign-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        # Signing inside make_vdi_app.py succeeds (delegates to the real
        # codesign); only the --verify calls in build.sh fail.
        _write_stub(stub_dir, "codesign",
                    "#!/bin/sh\n"
                    "for a in \"$@\"; do if [ \"$a\" = \"--verify\" ]; then exit 1; fi; done\n"
                    "exec /usr/bin/codesign \"$@\"\n")
        fixture = _compile_fixture(self)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-build-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "CV4PVE_VDI_BINARY": fixture,
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertFalse(os.path.exists(
            os.path.join(build_dir, f"cv4pve-vdi-{_version()}.zip")))
        self.assertFalse(os.path.exists(
            os.path.join(build_dir, "release-manifest")))

    def test_version_single_component_builds(self):
        checkout, _head = self._checkout()
        with open(os.path.join(checkout, "VERSION"), "w",
                  encoding="utf-8") as fh:
            fh.write("1\n")
        _must(["git", "add", "-A"], checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "version one"], checkout, _git_env())
        fixture = _compile_fixture(self)
        _dir, manifest = _build_override(self, checkout, fixture)
        self.assertEqual(manifest["version"], "1")

@unittest.skipUnless(DARWIN, "build.sh is macOS-only")
@unittest.skipUnless(HAVE_MAGICK, "icon.svg needs ImageMagick")
class BuildPinnedPathTests(unittest.TestCase):
    def test_pinned_path_calls_fetch_locked_binary(self):
        checkout, _head = _temp_checkout(self, [
            "build.sh", "make_vdi_app.py", "icon.svg", "VERSION",
            ".gitignore"])
        fixture = _compile_fixture(self)
        stub_module = (
            "import os, shutil\n"
            "def fetch_locked_binary(build_dir, version):\n"
            "    with open(os.environ['STUB_SYNC_CALLS'], 'a') as fh:\n"
            "        fh.write(f'{build_dir} {version}\\n')\n"
            "    out = os.path.join(build_dir, 'binary')\n"
            "    os.makedirs(out, exist_ok=True)\n"
            "    dest = os.path.join(out, 'cv4pve-vdi')\n"
            "    shutil.copy2(os.environ['STUB_FIXTURE'], dest)\n"
            "    os.chmod(dest, 0o755)\n"
            "    return dest\n")
        with open(os.path.join(checkout, "sync_upstream.py"), "w",
                  encoding="utf-8") as fh:
            fh.write(stub_module)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-pinned-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        calls_file = os.path.join(build_dir, "sync-calls.txt")
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "STUB_SYNC_CALLS": calls_file,
            "STUB_FIXTURE": fixture,
        })
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(calls_file, encoding="utf-8") as fh:
            calls = fh.read().strip()
        self.assertEqual(calls, f"{os.path.realpath(build_dir)} {_version()}")
        manifest = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        self.assertEqual(manifest["source"], f"upstream:{_version()}")


@unittest.skipUnless(DARWIN, "build.sh is macOS-only")
@unittest.skipUnless(HAVE_MAGICK, "icon.svg needs ImageMagick")
class BuildProvenanceMutationTests(unittest.TestCase):
    def test_mutation_during_fetch_refused_on_dirty_tree(self):
        checkout, _head = _temp_checkout(self, [
            "build.sh", "make_vdi_app.py", "sync_upstream.py", "icon.svg",
            "VERSION", ".gitignore"])
        stub_module = (
            "import os, shutil\n"
            "def fetch_locked_binary(build_dir, version):\n"
            "    with open('make_vdi_app.py', 'a') as fh:\n"
            "        fh.write('\\n# mutated during fetch\\n')\n"
            "    out = os.path.join(build_dir, 'binary')\n"
            "    os.makedirs(out, exist_ok=True)\n"
            "    dest = os.path.join(out, 'cv4pve-vdi')\n"
            "    shutil.copy2(os.environ['STUB_FIXTURE'], dest)\n"
            "    os.chmod(dest, 0o755)\n"
            "    return dest\n")
        with open(os.path.join(checkout, "sync_upstream.py"), "w",
                  encoding="utf-8") as fh:
            fh.write(stub_module)
        _must(["git", "add", "-A"], checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "stub sync"], checkout, _git_env())
        with open(os.path.join(checkout, "icon.svg"), "a",
                  encoding="utf-8") as fh:
            fh.write("\n")
        fixture = _compile_fixture(self)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-pinned-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "STUB_FIXTURE": fixture,
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("changed during the build", proc.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(build_dir, "release-manifest")))


@unittest.skipUnless(DARWIN, "build.sh is macOS-only")
class BuildRefusalTests(unittest.TestCase):
    def _checkout(self, names=("build.sh", "VERSION", ".gitignore")):
        return _temp_checkout(self, list(names))

    def test_invalid_version_refused(self):
        checkout, _head = self._checkout()
        with open(os.path.join(checkout, "VERSION"), "w",
                  encoding="utf-8") as fh:
            fh.write("v1.2\n")
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": os.path.join(checkout, ".build")})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("VERSION", proc.stderr)

    def test_build_dir_symlink_refused(self):
        checkout, _head = self._checkout()
        real = os.path.join(checkout, "real-build")
        os.makedirs(real)
        link = os.path.join(checkout, "link-build")
        os.symlink(real, link)
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": link})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("symbolic link", proc.stderr)

    def test_build_dir_inside_checkout_not_ignored_refused(self):
        checkout, _head = self._checkout(names=("build.sh", "VERSION"))
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": os.path.join(checkout, "build")})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not ignored", proc.stderr)

    def test_version_four_components_refused(self):
        checkout, _head = self._checkout()
        with open(os.path.join(checkout, "VERSION"), "w",
                  encoding="utf-8") as fh:
            fh.write(".".join(["1", "2", "3", "4"]) + "\n")
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": os.path.join(checkout, ".build")})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("VERSION", proc.stderr)

    def test_git_rev_parse_failure_refused(self):
        checkout, _head = self._checkout()
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-git-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "git",
                    "#!/bin/sh\n"
                    "if [ \"$1\" = \"rev-parse\" ]; then exit 1; fi\n"
                    "exec /usr/bin/git \"$@\"\n")
        fixture = _compile_fixture(self)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-build-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "CV4PVE_VDI_BINARY": fixture,
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot identify the source commit", proc.stderr)

    def test_git_status_failure_refused(self):
        checkout, _head = self._checkout()
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-git-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "git",
                    "#!/bin/sh\n"
                    "if [ \"$1\" = \"status\" ]; then exit 1; fi\n"
                    "exec /usr/bin/git \"$@\"\n")
        fixture = _compile_fixture(self)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-build-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "CV4PVE_VDI_BINARY": fixture,
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot determine the source checkout state", proc.stderr)

    def test_pinned_fetch_failure_refused(self):
        checkout, _head = self._checkout(
            names=("build.sh", "make_vdi_app.py", "icon.svg", "VERSION",
                   ".gitignore"))
        with open(os.path.join(checkout, "sync_upstream.py"), "w",
                  encoding="utf-8") as fh:
            fh.write("def fetch_locked_binary(build_dir, version):\n"
                     "    raise RuntimeError('boom')\n")
        build_dir = tempfile.mkdtemp(prefix="cv4pve-pinned-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": build_dir})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("could not obtain", proc.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(build_dir, "release-manifest")))

    def test_lock_contention_refused(self):
        checkout, _head = self._checkout()
        fixture = _compile_fixture(self)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-lock-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        lock_fd = os.open(os.path.join(build_dir, ".build.lock"),
                          os.O_CREAT | os.O_RDWR)
        self.addCleanup(os.close, lock_fd)
        fcntl.lockf(lock_fd, fcntl.LOCK_EX)
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "CV4PVE_VDI_BINARY": fixture,
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("another build", proc.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(build_dir, "release-manifest")))

    def test_assume_unchanged_refused(self):
        checkout, _head = self._checkout()
        _must(["git", "update-index", "--assume-unchanged", "VERSION"],
              checkout, _git_env())
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": os.path.join(checkout, ".build")})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("assume-unchanged", proc.stderr)

    def test_ls_files_failure_refused(self):
        checkout, _head = self._checkout()
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-git-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "git",
                    "#!/bin/sh\n"
                    "case \" $* \" in *\" ls-files \"*) exit 128;; esac\n"
                    "exec /usr/bin/git \"$@\"\n")
        fixture = _compile_fixture(self)
        build_dir = tempfile.mkdtemp(prefix="cv4pve-build-")
        self.addCleanup(shutil.rmtree, build_dir, ignore_errors=True)
        proc = _run([os.path.join(checkout, "build.sh")], checkout, {
            "BUILD_DIR": build_dir,
            "CV4PVE_VDI_BINARY": fixture,
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        })
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot list tracked files", proc.stderr)
        self.assertFalse(os.path.exists(
            os.path.join(build_dir, "release-manifest")))

    def test_missing_override_binary_refused(self):
        checkout, _head = self._checkout()
        proc = _run([os.path.join(checkout, "build.sh")], checkout,
                    {"BUILD_DIR": os.path.join(checkout, ".build"),
                     "CV4PVE_VDI_BINARY": "/nonexistent/cv4pve-vdi"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not an executable file", proc.stderr)


def _install_stubs(testcase, state_dir):
    stub_dir = tempfile.mkdtemp(prefix="cv4pve-install-stubs-")
    testcase.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
    _write_stub(stub_dir, "open",
                "#!/bin/sh\ntouch \"$STUB_STATE/opened\"\nexit 0\n")
    _write_stub(stub_dir, "pgrep",
                "#!/bin/sh\n"
                "if [ -f \"$STUB_STATE/running\" ] || [ -f \"$STUB_STATE/opened\" ]; then\n"
                "  exit 0\nfi\nexit 1\n")
    _write_stub(stub_dir, "osascript",
                "#!/bin/sh\nrm -f \"$STUB_STATE/running\"\nexit 0\n")
    return {
        "PATH": stub_dir + os.pathsep + os.environ.get("PATH", ""),
        "STUB_STATE": state_dir,
    }


@unittest.skipUnless(DARWIN, "install.sh is macOS-only")
@unittest.skipUnless(HAVE_CC, "cc not available for the fixture binary")
@unittest.skipUnless(HAVE_MAGICK, "icon.svg needs ImageMagick")
class InstallTests(unittest.TestCase):
    def setUp(self):
        self.checkout, self.head = _temp_checkout(self, [
            "build.sh", "install.sh", "make_vdi_app.py", "sync_upstream.py",
            "icon.svg", "VERSION", ".gitignore"])
        fixture = _compile_fixture(self)
        self.build_dir, self.manifest = _build_override(
            self, self.checkout, fixture)
        self.install_dir = tempfile.mkdtemp(prefix="cv4pve-install-")
        self.addCleanup(shutil.rmtree, self.install_dir, ignore_errors=True)
        self.state_dir = tempfile.mkdtemp(prefix="cv4pve-install-state-")
        self.addCleanup(shutil.rmtree, self.state_dir, ignore_errors=True)

    def _env(self, build_dir, extra=None):
        env = _install_stubs(self, self.state_dir)
        env["BUILD_DIR"] = build_dir
        env["INSTALL_DIR"] = self.install_dir
        if extra:
            env.update(extra)
        return env

    def _run_install(self, build_dir, extra=None):
        return _run([os.path.join(self.checkout, "install.sh")], self.checkout,
                    self._env(build_dir, extra))

    def _assert_untouched(self):
        self.assertFalse(os.path.exists(
            os.path.join(self.install_dir, "cv4pve-vdi.app")))

    def _mutated_build(self, mutate):
        build_dir = _copy_build(self, self.build_dir)
        manifest_path = os.path.join(build_dir, "release-manifest")
        fields = _manifest_fields(manifest_path)
        mutate(build_dir, fields)
        _write_manifest(manifest_path, fields)
        return build_dir

    def test_happy_path_installs_and_relaunches(self):
        proc = self._run_install(self.build_dir)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        installed = os.path.join(self.install_dir, "cv4pve-vdi.app")
        with open(os.path.join(installed, "Contents", "Info.plist"), "rb") as fh:
            plist = plistlib.load(fh)
        self.assertEqual(plist["CFBundleName"], "cv4pve-vdi")
        self.assertTrue(os.path.exists(
            os.path.join(self.state_dir, "opened")))

    def test_quit_success_path_installs(self):
        installed_exe = os.path.join(
            self.install_dir, "cv4pve-vdi.app", "Contents", "MacOS",
            "cv4pve-vdi")
        os.makedirs(os.path.dirname(installed_exe))
        with open(installed_exe, "w", encoding="utf-8") as fh:
            fh.write("old bundle marker\n")
        with open(os.path.join(self.state_dir, "running"), "w",
                  encoding="utf-8") as fh:
            fh.write("")
        proc = self._run_install(self.build_dir)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(installed_exe, "rb") as fh:
            self.assertNotEqual(fh.read(), b"old bundle marker\n")

    def test_swap_failure_relaunches_previous_app(self):
        installed_exe = os.path.join(
            self.install_dir, "cv4pve-vdi.app", "Contents", "MacOS",
            "cv4pve-vdi")
        os.makedirs(os.path.dirname(installed_exe))
        with open(installed_exe, "w", encoding="utf-8") as fh:
            fh.write("old bundle marker\n")
        stub_module = (
            "import os\n"
            "def install(bundle, dest_root=None, before_swap=None):\n"
            "    open(os.path.join(os.environ['STUB_STATE'], 'swap-called'), 'w').close()\n"
            "    raise SystemExit(3)\n")
        with open(os.path.join(self.checkout, "make_vdi_app.py"), "w",
                  encoding="utf-8") as fh:
            fh.write(stub_module)
        proc = self._run_install(
            self.build_dir, {"ALLOW_DIRTY_INSTALL": "1"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertEqual(proc.returncode, 3)
        self.assertTrue(os.path.exists(
            os.path.join(self.state_dir, "swap-called")))
        self.assertTrue(os.path.exists(
            os.path.join(self.state_dir, "opened")))
        with open(installed_exe, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "old bundle marker\n")

    def test_duplicate_manifest_field_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        with open(os.path.join(build_dir, "release-manifest"), "a",
                  encoding="utf-8") as fh:
            fh.write(f"sha256={self.manifest['sha256']}\n")
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("exactly one 'sha256'", proc.stderr)
        self._assert_untouched()

    def test_missing_source_dirty_refused(self):
        def mutate(_build_dir, fields):
            fields.pop("source_dirty", None)
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("exactly one 'source_dirty'", proc.stderr)
        self._assert_untouched()

    def test_version_mismatch_refused(self):
        def mutate(_build_dir, fields):
            fields["version"] = "0.0.1"
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn(f"not {_version()}", proc.stderr)
        self._assert_untouched()

    def test_traversal_artifact_name_refused(self):
        def mutate(_build_dir, fields):
            fields["artifact"] = "../evil.zip"
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not the expected", proc.stderr)
        self._assert_untouched()

    def test_sha_mismatch_refused(self):
        def mutate(_build_dir, fields):
            fields["sha256"] = "0" * 64
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("changed after", proc.stderr)
        self._assert_untouched()

    def test_commit_mismatch_refused(self):
        def mutate(_build_dir, fields):
            fields["source_commit"] = "0" * 40
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not HEAD", proc.stderr)
        self._assert_untouched()

    def test_recorded_dirty_refused_without_allow_flag(self):
        def mutate(_build_dir, fields):
            fields["source_dirty"] = "1"
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("built from a dirty tree", proc.stderr)
        self._assert_untouched()

    def test_artifact_symlink_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        artifact = os.path.join(build_dir, self.manifest["artifact"])
        target = artifact + ".real"
        os.rename(artifact, target)
        os.symlink(target, artifact)
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not a regular file", proc.stderr)
        self._assert_untouched()

    def test_artifact_missing_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        os.unlink(os.path.join(build_dir, self.manifest["artifact"]))
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("missing or is not a regular file", proc.stderr)
        self._assert_untouched()

    def test_allow_dirty_installs_recorded_dirty_artifact(self):
        def mutate(_build_dir, fields):
            fields["source_dirty"] = "1"
            fields["source_commit"] = "0" * 40
        proc = self._run_install(
            self._mutated_build(mutate), {"ALLOW_DIRTY_INSTALL": "1"})
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertTrue(os.path.isdir(
            os.path.join(self.install_dir, "cv4pve-vdi.app")))

    def test_wrong_bundle_identifier_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        fields = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        build_dir = _rezip_with_plist_edit(
            self, build_dir, fields, "CFBundleIdentifier", "com.example.wrong")
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metadata does not match", proc.stderr)
        self._assert_untouched()

    def test_wrong_bundle_name_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        fields = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        build_dir = _rezip_with_plist_edit(
            self, build_dir, fields, "CFBundleName", "wrong-name")
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metadata does not match", proc.stderr)
        self._assert_untouched()

    def test_codesign_failure_refused(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-codesign-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "codesign", "#!/bin/sh\nexit 1\n")
        env = self._env(self.build_dir, {
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", "")})
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid code signature", proc.stderr)
        self._assert_untouched()

    def test_relaunch_open_failure_exits_nonzero(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-open-fail-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "open", "#!/bin/sh\nexit 1\n")
        _write_stub(stub_dir, "sleep", "#!/bin/sh\nexit 0\n")
        env = self._env(self.build_dir, {
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", "")})
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("did not launch", proc.stderr)
        self.assertTrue(os.path.isdir(
            os.path.join(self.install_dir, "cv4pve-vdi.app")))

    def test_source_dirty_malformed_refused(self):
        def mutate(_build_dir, fields):
            fields["source_dirty"] = "2"
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("must be 0 or 1", proc.stderr)
        self._assert_untouched()

    def test_sha_malformed_refused(self):
        def mutate(_build_dir, fields):
            fields["sha256"] = "zz"
        proc = self._run_install(self._mutated_build(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not a SHA-256", proc.stderr)
        self._assert_untouched()

    def test_build_dir_symlink_refused(self):
        link = os.path.join(self.checkout, "link-build")
        os.symlink(self.build_dir, link)
        proc = self._run_install(link, {"ALLOW_DIRTY_INSTALL": "1"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("symbolic link", proc.stderr)
        self._assert_untouched()

    def test_manifest_missing_refused(self):
        empty = tempfile.mkdtemp(prefix="cv4pve-empty-build-")
        self.addCleanup(shutil.rmtree, empty, ignore_errors=True)
        proc = self._run_install(empty)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("release-manifest is missing", proc.stderr)
        self._assert_untouched()

    def test_git_status_failure_refused_without_allow(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-git-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "git",
                    "#!/bin/sh\n"
                    "if [ \"$1\" = \"status\" ]; then exit 1; fi\n"
                    "exec /usr/bin/git \"$@\"\n")
        env = self._env(self.build_dir, {
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", "")})
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot determine", proc.stderr)
        self._assert_untouched()

    def test_git_status_failure_proceeds_with_allow(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-git-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "git",
                    "#!/bin/sh\n"
                    "if [ \"$1\" = \"status\" ]; then exit 1; fi\n"
                    "exec /usr/bin/git \"$@\"\n")
        env = self._env(self.build_dir, {"ALLOW_DIRTY_INSTALL": "1"})
        env["PATH"] = stub_dir + os.pathsep + env["PATH"]
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)

    def test_wrong_bundle_version_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        fields = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        build_dir = _rezip_with_plist_edit(
            self, build_dir, fields, "CFBundleVersion", "0.0.1")
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metadata does not match", proc.stderr)
        self._assert_untouched()

    def test_relaunch_dies_after_start_exits_nonzero(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-pgrep-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "open",
                    "#!/bin/sh\ntouch \"$STUB_STATE/opened\"\nexit 0\n")
        _write_stub(stub_dir, "osascript", "#!/bin/sh\nexit 0\n")
        _write_stub(stub_dir, "pgrep",
                    "#!/bin/sh\n"
                    "c=0\n"
                    "if [ -f \"$STUB_STATE/count\" ]; then c=$(cat \"$STUB_STATE/count\"); fi\n"
                    "c=$((c + 1))\n"
                    "printf %s \"$c\" > \"$STUB_STATE/count\"\n"
                    "if [ -f \"$STUB_STATE/opened\" ] && [ \"$c\" -le 2 ]; then exit 0; fi\n"
                    "exit 1\n")
        env = self._env(self.build_dir, {
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", "")})
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("did not stay running", proc.stderr)
        self.assertTrue(os.path.isdir(
            os.path.join(self.install_dir, "cv4pve-vdi.app")))

    def test_two_component_version_installs(self):
        checkout, _head = _temp_checkout(self, [
            "build.sh", "install.sh", "make_vdi_app.py", "sync_upstream.py",
            "icon.svg", "VERSION", ".gitignore"])
        with open(os.path.join(checkout, "VERSION"), "w",
                  encoding="utf-8") as fh:
            fh.write("1.8\n")
        _must(["git", "add", "-A"], checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "two component version"],
              checkout, _git_env())
        fixture = _compile_fixture(self)
        build_dir, _manifest = _build_override(self, checkout, fixture)
        env = _install_stubs(self, self.state_dir)
        env["BUILD_DIR"] = build_dir
        env["INSTALL_DIR"] = self.install_dir
        proc = _run([os.path.join(checkout, "install.sh")], checkout, env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(os.path.join(self.install_dir, "cv4pve-vdi.app",
                               "Contents", "Info.plist"), "rb") as fh:
            plist = plistlib.load(fh)
        self.assertEqual(plist["CFBundleVersion"], "1.8")

    def test_manifest_symlink_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        manifest = os.path.join(build_dir, "release-manifest")
        elsewhere = manifest + ".elsewhere"
        os.rename(manifest, elsewhere)
        os.symlink(elsewhere, manifest)
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not a regular file", proc.stderr)
        self._assert_untouched()

    def test_short_version_mismatch_refused(self):
        build_dir = _copy_build(self, self.build_dir)
        fields = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        build_dir = _rezip_with_plist_edit(
            self, build_dir, fields, "CFBundleShortVersionString", "0.0.1")
        proc = self._run_install(build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metadata does not match", proc.stderr)
        self._assert_untouched()

    def _seed_previous_bundle(self):
        installed_exe = os.path.join(
            self.install_dir, "cv4pve-vdi.app", "Contents", "MacOS",
            "cv4pve-vdi")
        os.makedirs(os.path.dirname(installed_exe))
        with open(installed_exe, "w", encoding="utf-8") as fh:
            fh.write("old bundle marker\n")
        os.chmod(installed_exe, 0o755)
        return installed_exe

    def test_open_failure_rolls_back_previous_bundle(self):
        installed_exe = self._seed_previous_bundle()
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-open-fail-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "open", "#!/bin/sh\nexit 1\n")
        env = self._env(self.build_dir)
        env["PATH"] = stub_dir + os.pathsep + env["PATH"]
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        with open(installed_exe, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "old bundle marker\n")

    def test_dies_after_start_rolls_back_previous_bundle(self):
        installed_exe = self._seed_previous_bundle()
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-dies-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "open",
                    "#!/bin/sh\n"
                    "touch \"$STUB_STATE/opened\"\n"
                    "rm -f \"$STUB_STATE/died\"\n"
                    "exit 0\n")
        _write_stub(stub_dir, "pgrep",
                    "#!/bin/sh\n"
                    "if [ -f \"$STUB_STATE/running\" ]; then exit 0; fi\n"
                    "if [ -f \"$STUB_STATE/opened\" ] && [ ! -f \"$STUB_STATE/died\" ]; then exit 0; fi\n"
                    "exit 1\n")
        _write_stub(stub_dir, "sleep",
                    "#!/bin/sh\n"
                    "if [ -f \"$STUB_STATE/opened\" ]; then touch \"$STUB_STATE/died\"; fi\n"
                    "exit 0\n")
        _write_stub(stub_dir, "osascript", "#!/bin/sh\nexit 0\n")
        env = self._env(self.build_dir)
        env["PATH"] = stub_dir + os.pathsep + env["PATH"]
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("did not stay running", proc.stderr)
        with open(installed_exe, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "old bundle marker\n")

    def test_pgrep_error_refused(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-pgrep-error-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "pgrep", "#!/bin/sh\nexit 3\n")
        env = self._env(self.build_dir)
        env["PATH"] = stub_dir + os.pathsep + env["PATH"]
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("pgrep failed", proc.stderr)
        self._assert_untouched()

    def test_metachar_install_dir_pattern_escaped(self):
        install_dir = os.path.join(
            tempfile.mkdtemp(prefix="cv4pve-meta-"), "Apps (old)")
        os.makedirs(install_dir)
        self.addCleanup(shutil.rmtree, os.path.dirname(install_dir),
                        ignore_errors=True)
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-pgrep-record-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "pgrep",
                    "#!/bin/sh\n"
                    "printf '%s\\n' \"$*\" >> \"$STUB_STATE/pgrep-args.txt\"\n"
                    "if [ -f \"$STUB_STATE/opened\" ]; then exit 0; fi\n"
                    "exit 1\n")
        env = self._env(self.build_dir, {"INSTALL_DIR": install_dir})
        env["PATH"] = stub_dir + os.pathsep + env["PATH"]
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        with open(os.path.join(self.state_dir, "pgrep-args.txt"),
                  encoding="utf-8") as fh:
            recorded = fh.read()
        self.assertIn("\\(", recorded)

    def test_still_running_app_refused_and_left_intact(self):
        installed_exe = os.path.join(
            self.install_dir, "cv4pve-vdi.app", "Contents", "MacOS",
            "cv4pve-vdi")
        os.makedirs(os.path.dirname(installed_exe))
        with open(installed_exe, "w", encoding="utf-8") as fh:
            fh.write("old bundle marker\n")
        os.chmod(installed_exe, 0o755)
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-still-running-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "pgrep", "#!/bin/sh\nexit 0\n")
        _write_stub(stub_dir, "osascript", "#!/bin/sh\nexit 0\n")
        _write_stub(stub_dir, "sleep", "#!/bin/sh\nexit 0\n")
        env = self._env(self.build_dir, {
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", "")})
        proc = _run([os.path.join(self.checkout, "install.sh")],
                    self.checkout, env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("still running", proc.stderr)
        with open(installed_exe, encoding="utf-8") as fh:
            self.assertEqual(fh.read(), "old bundle marker\n")


@unittest.skipUnless(DARWIN, "install.sh is macOS-only")
class InstallGuardTests(unittest.TestCase):
    def test_install_refuses_dirty_checkout(self):
        tmp, _head = _temp_checkout(self, ["install.sh", "VERSION"])
        with open(os.path.join(tmp, "VERSION"), "a", encoding="utf-8") as fh:
            fh.write("\n")
        with tempfile.TemporaryDirectory(prefix="cv4pve-install-test-") as dest:
            proc = _run([os.path.join(tmp, "install.sh")], tmp,
                        {"INSTALL_DIR": dest})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("dirty", proc.stderr)

    def test_install_refuses_checkout_as_install_dir(self):
        tmp, _head = _temp_checkout(self, ["install.sh", "VERSION"])
        proc = _run([os.path.join(tmp, "install.sh")], tmp,
                    {"INSTALL_DIR": tmp})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("source checkout", proc.stderr)

    def test_install_refuses_missing_install_dir(self):
        tmp, _head = _temp_checkout(self, ["install.sh", "VERSION"])
        proc = _run([os.path.join(tmp, "install.sh")], tmp,
                    {"INSTALL_DIR": os.path.join(tmp, "does-not-exist")})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("does not exist", proc.stderr)

    def test_install_refuses_invalid_version(self):
        tmp, _head = _temp_checkout(self, ["install.sh", "VERSION"])
        with open(os.path.join(tmp, "VERSION"), "w", encoding="utf-8") as fh:
            fh.write("v1.2\n")
        with tempfile.TemporaryDirectory(prefix="cv4pve-install-test-") as dest:
            proc = _run([os.path.join(tmp, "install.sh")], tmp,
                        {"INSTALL_DIR": dest})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("VERSION", proc.stderr)


@unittest.skipUnless(DARWIN, "release.sh is macOS-only")
@unittest.skipUnless(HAVE_CC, "cc not available for the fixture binary")
@unittest.skipUnless(HAVE_MAGICK, "icon.svg needs ImageMagick")
class ReleaseTests(unittest.TestCase):
    def setUp(self):
        self.checkout, self.head = _temp_checkout(self, [
            "build.sh", "release.sh", "make_vdi_app.py", "sync_upstream.py",
            "icon.svg", "VERSION", "CHANGELOG.md", ".gitignore"])
        _must(["git", "remote", "add", "origin",
               "https://github.com/woodsonl/cv4pve-tigervnc.git"],
              self.checkout, _git_env())
        fixture = _compile_fixture(self)
        self.build_dir, self.manifest, self.head = _build_pinned(
            self, self.checkout, fixture)
        self.version = _version()

    def _env(self, extra=None):
        env = _gh_stub_env(self, {
            "BUILD_DIR": self.build_dir,
            "RELEASE_DRY_RUN": "1",
            "STUB_HEAD_SHA": self.head,
        })
        if extra:
            env.update(extra)
        return env

    def _run_release(self, env, build_dir=None):
        if build_dir is not None:
            env["BUILD_DIR"] = build_dir
        return _run([os.path.join(self.checkout, "release.sh")],
                    self.checkout, env)

    def _mutated_manifest(self, mutate):
        build_dir = _copy_build(self, self.build_dir)
        manifest_path = os.path.join(build_dir, "release-manifest")
        fields = _manifest_fields(manifest_path)
        mutate(fields)
        _write_manifest(manifest_path, fields)
        return build_dir

    def _bare_origin(self):
        bare = tempfile.mkdtemp(prefix="cv4pve-bare-")
        self.addCleanup(shutil.rmtree, bare, ignore_errors=True)
        _must(["git", "init", "-q", "--bare", bare], self.checkout, _git_env())
        _must(["git", "remote", "set-url", "origin", bare],
              self.checkout, _git_env())
        branch = _run(["git", "branch", "--show-current"],
                      self.checkout).stdout.strip()
        _must(["git", "push", "-q", "origin", f"HEAD:refs/heads/{branch}"],
              self.checkout, _git_env())
        return bare

    def test_dry_run_would_publish(self):
        env = self._env()
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn(f"would publish release v{self.version}", proc.stdout)
        self.assertIn("ref/heads/", _stub_calls(env))

    def test_dry_run_refuses_recorded_dirty_manifest(self):
        def mutate(fields):
            fields["source_dirty"] = "1"
        env = self._env()
        proc = self._run_release(env, self._mutated_manifest(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("built from a dirty tree", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_dry_run_refuses_origin_tip_mismatch(self):
        env = self._env({"STUB_HEAD_SHA": "0" * 40})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not the tip", proc.stderr)

    def test_dry_run_refuses_published_release(self):
        env = self._env({
            "STUB_RELEASE_EXISTS": "1",
            "STUB_ASSET_NAME": self.manifest["artifact"],
        })
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("already published", proc.stderr)

    def test_dry_run_reports_resume_for_partial_release(self):
        env = self._env({"STUB_RELEASE_EXISTS": "1", "STUB_ASSET_NAME": ""})
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("would resume", proc.stdout)

    def test_lookup_failure_is_not_treated_as_absence(self):
        env = self._env({"STUB_RELEASE_ERROR": "HTTP 500 boom"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot check whether release", proc.stderr)

    def test_auth_failure_refused(self):
        env = self._env({"STUB_AUTH_FAIL": "1"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not authenticated", proc.stderr)

    def test_gh_host_mismatch_refused_before_gh(self):
        env = self._env({"GH_HOST": "example.com"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("GH_HOST must be github.com", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_repo_view_failure_refused(self):
        env = self._env({"STUB_REPO_FAIL": "1"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot derive", proc.stderr)

    def test_annotated_tag_dry_run_passes(self):
        env = self._env({"STUB_TAG_ANNOTATED": "1"})
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("would publish", proc.stdout)

    def test_source_commit_mismatch_refused_before_gh(self):
        def mutate(fields):
            fields["source_commit"] = "0" * 40
        env = self._env()
        proc = self._run_release(env, self._mutated_manifest(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not HEAD", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_sha_format_refused_before_gh(self):
        def mutate(fields):
            fields["sha256"] = "zz"
        env = self._env()
        proc = self._run_release(env, self._mutated_manifest(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not a SHA-256", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_detached_head_refused_before_gh(self):
        _must(["git", "checkout", "-q", "--detach", "HEAD"],
              self.checkout, _git_env())
        env = self._env()
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("detached", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_missing_changelog_section_refused_before_gh(self):
        changelog = os.path.join(self.checkout, "CHANGELOG.md")
        with open(changelog, encoding="utf-8") as fh:
            text = fh.read()
        text = text.replace(f"## [{self.version}] -",
                            "## [0.0.0] -", 1)
        with open(changelog, "w", encoding="utf-8") as fh:
            fh.write(text)
        _must(["git", "add", "-A"], self.checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "drop section"],
              self.checkout, _git_env())
        new_head = _run(["git", "rev-parse", "HEAD"],
                        self.checkout).stdout.strip()
        fixture = _compile_fixture(self)
        build_dir, _fields, new_head = _build_pinned(
            self, self.checkout, fixture)
        env = self._env({"STUB_HEAD_SHA": new_head})
        proc = self._run_release(env, build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("no section", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_wrong_bundle_identifier_refused_before_gh(self):
        build_dir = _copy_build(self, self.build_dir)
        fields = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        build_dir = _rezip_with_plist_edit(
            self, build_dir, fields, "CFBundleIdentifier", "com.example.wrong")
        env = self._env()
        proc = self._run_release(env, build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metadata does not match", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_remote_tag_at_head_dry_run_passes(self):
        env = self._env({"STUB_TAG_SHA": self.head})
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("would publish", proc.stdout)

    def test_remote_tag_wrong_sha_refused(self):
        env = self._env({"STUB_TAG_SHA": "0" * 40})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("does not point at HEAD", proc.stderr)

    def test_heads_lookup_failure_refused(self):
        env = self._env({"STUB_HEADS_ERROR": "HTTP 500 boom"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot read origin/", proc.stderr)

    def test_dirty_worktree_refused_before_gh(self):
        with open(os.path.join(self.checkout, "CHANGELOG.md"), "a",
                  encoding="utf-8") as fh:
            fh.write("\ndirty\n")
        env = self._env()
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("dirty", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_codesign_failure_refused_before_gh(self):
        stub_dir = tempfile.mkdtemp(prefix="cv4pve-codesign-stub-")
        self.addCleanup(shutil.rmtree, stub_dir, ignore_errors=True)
        _write_stub(stub_dir, "codesign", "#!/bin/sh\nexit 1\n")
        env = self._env({
            "PATH": stub_dir + os.pathsep + os.environ.get("PATH", "")})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("invalid code signature", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_sha_mismatch_refused_before_gh(self):
        def mutate(fields):
            fields["sha256"] = "0" * 64
        env = self._env()
        proc = self._run_release(env, self._mutated_manifest(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("changed after", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_version_mismatch_manifest_refused_before_gh(self):
        def mutate(fields):
            fields["version"] = "0.0.1"
        env = self._env()
        proc = self._run_release(env, self._mutated_manifest(mutate))
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("built as version 0.0.1", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_local_stale_tag_refused_in_dry_run(self):
        _must(["git", "tag", f"v{self.version}"], self.checkout, _git_env())
        _must(["git", "commit", "-q", "--allow-empty", "-m", "move head"],
              self.checkout, _git_env())
        new_head = _run(["git", "rev-parse", "HEAD"],
                        self.checkout).stdout.strip()
        fixture = _compile_fixture(self)
        build_dir, _fields, new_head = _build_pinned(
            self, self.checkout, fixture)
        env = self._env({"STUB_HEAD_SHA": new_head})
        proc = self._run_release(env, build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("local tag", proc.stderr)

    def test_local_tag_at_head_push_only_publish(self):
        bare = self._bare_origin()
        _must(["git", "tag", f"v{self.version}"], self.checkout, _git_env())
        env = self._env({"RELEASE_DRY_RUN": "0"})
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        tagged = _run(["git", "--git-dir", bare, "rev-parse",
                       f"refs/tags/v{self.version}"], self.checkout)
        self.assertEqual(tagged.stdout.strip(), self.head)
        self.assertIn("release create", _stub_calls(env))

    def test_resume_upload_failure_refused(self):
        env = self._env({
            "RELEASE_DRY_RUN": "0",
            "STUB_RELEASE_EXISTS": "1",
            "STUB_ASSET_NAME": "",
            "STUB_UPLOAD_FAIL": "1",
        })
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("resuming release", proc.stderr)

    def test_draft_release_refused(self):
        env = self._env({
            "STUB_RELEASE_EXISTS": "1",
            "STUB_RELEASE_DRAFT": "1",
            "STUB_ASSET_NAME": "",
        })
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("unpublished draft", proc.stderr)

    def test_prerelease_refused(self):
        env = self._env({
            "STUB_RELEASE_EXISTS": "1",
            "STUB_RELEASE_PRERELEASE": "1",
            "STUB_ASSET_NAME": self.manifest["artifact"],
        })
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("prerelease", proc.stderr)

    def test_gh_repo_mismatch_refused(self):
        env = self._env({"GH_REPO": "someone-else/other"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("does not match", proc.stderr)
        self.assertNotIn("ref/heads/", _stub_calls(env))

    def test_gh_repo_accepted_forms_pass(self):
        for value in ("woodsonl/cv4pve-tigervnc",
                      "github.com/woodsonl/cv4pve-tigervnc"):
            with self.subTest(value=value):
                env = self._env({"GH_REPO": value})
                proc = self._run_release(env)
                self.assertEqual(proc.returncode, 0,
                                 proc.stderr + proc.stdout)

    def test_manifest_symlink_refused_before_gh(self):
        build_dir = _copy_build(self, self.build_dir)
        manifest = os.path.join(build_dir, "release-manifest")
        elsewhere = manifest + ".elsewhere"
        os.rename(manifest, elsewhere)
        os.symlink(elsewhere, manifest)
        env = self._env()
        proc = self._run_release(env, build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("not a regular file", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_two_component_version_dry_run_passes(self):
        checkout, _head = _temp_checkout(self, [
            "build.sh", "release.sh", "make_vdi_app.py", "sync_upstream.py",
            "icon.svg", "VERSION", "CHANGELOG.md", ".gitignore"])
        with open(os.path.join(checkout, "VERSION"), "w",
                  encoding="utf-8") as fh:
            fh.write("1.8\n")
        changelog = os.path.join(checkout, "CHANGELOG.md")
        with open(changelog, encoding="utf-8") as fh:
            text = fh.read()
        text = text.replace(f"## [{self.version}] -", "## [1.8] -", 1)
        with open(changelog, "w", encoding="utf-8") as fh:
            fh.write(text)
        _must(["git", "add", "-A"], checkout, _git_env())
        _must(["git", "commit", "-q", "-m", "two component version"],
              checkout, _git_env())
        head = _run(["git", "rev-parse", "HEAD"], checkout).stdout.strip()
        fixture = _compile_fixture(self)
        build_dir, _manifest, head = _build_pinned(self, checkout, fixture)
        env = _gh_stub_env(self, {
            "BUILD_DIR": build_dir,
            "RELEASE_DRY_RUN": "1",
            "STUB_HEAD_SHA": head,
        })
        proc = _run([os.path.join(checkout, "release.sh")], checkout, env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("would publish release v1.8", proc.stdout)

    def test_remote_tag_at_head_real_publish(self):
        bare = self._bare_origin()
        _must(["git", "tag", f"v{self.version}"], self.checkout, _git_env())
        _must(["git", "push", "-q", "origin", f"refs/tags/v{self.version}"],
              self.checkout, _git_env())
        env = self._env({
            "RELEASE_DRY_RUN": "0",
            "STUB_TAG_SHA": self.head,
        })
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        tagged = _run(["git", "--git-dir", bare, "rev-parse",
                       f"refs/tags/v{self.version}"], self.checkout)
        self.assertEqual(tagged.stdout.strip(), self.head)
        self.assertIn("release create", _stub_calls(env))

    def test_tag_lookup_failure_refused(self):
        env = self._env({"STUB_TAG_ERROR": "HTTP 500 boom"})
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("cannot check whether tag", proc.stderr)

    def test_short_version_mismatch_refused_before_gh(self):
        build_dir = _copy_build(self, self.build_dir)
        fields = _manifest_fields(os.path.join(build_dir, "release-manifest"))
        build_dir = _rezip_with_plist_edit(
            self, build_dir, fields, "CFBundleShortVersionString", "0.0.1")
        env = self._env()
        proc = self._run_release(env, build_dir)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("metadata does not match", proc.stderr)
        self.assertEqual(_stub_calls(env), "")

    def test_publish_pushes_tag_and_creates_release_via_stubs(self):
        bare = self._bare_origin()
        env = self._env({"RELEASE_DRY_RUN": "0"})
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        tagged = _run(["git", "--git-dir", bare, "rev-parse",
                       f"refs/tags/v{self.version}"], self.checkout)
        self.assertEqual(tagged.returncode, 0, tagged.stderr)
        self.assertEqual(tagged.stdout.strip(), self.head)
        branch = _run(["git", "branch", "--show-current"],
                      self.checkout).stdout.strip()
        tip = _run(["git", "--git-dir", bare, "rev-parse",
                    f"refs/heads/{branch}"], self.checkout)
        self.assertEqual(tip.stdout.strip(), self.head)
        calls = _stub_calls(env)
        self.assertIn("release create", calls)
        self.assertIn("--verify-tag", calls)
        with open(env["STUB_NOTES"], encoding="utf-8") as fh:
            notes = fh.read()
        self.assertIn("build.sh", notes)
        self.assertIn("Installing this build", notes)
        self.assertNotIn("# Changelog", notes)
        self.assertLess(notes.index("build.sh"),
                        notes.index("Installing this build"))

    def test_resume_uploads_missing_asset(self):
        self._bare_origin()
        env = self._env({
            "RELEASE_DRY_RUN": "0",
            "STUB_RELEASE_EXISTS": "1",
            "STUB_ASSET_NAME": "",
        })
        proc = self._run_release(env)
        self.assertEqual(proc.returncode, 0, proc.stderr + proc.stdout)
        self.assertIn("upload resumed", proc.stdout)
        self.assertIn("release upload", _stub_calls(env))

    def test_create_failure_refused_after_tag_push(self):
        bare = self._bare_origin()
        env = self._env({
            "RELEASE_DRY_RUN": "0",
            "STUB_CREATE_FAIL": "1",
        })
        proc = self._run_release(env)
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("creating release", proc.stderr)
        tagged = _run(["git", "--git-dir", bare, "rev-parse",
                       f"refs/tags/v{self.version}"], self.checkout)
        self.assertEqual(tagged.returncode, 0, tagged.stderr)


    def test_install_refuses_invalid_allow_dirty_value(self):
        tmp, _head = _temp_checkout(self, ["install.sh", "VERSION"])
        with tempfile.TemporaryDirectory(prefix="cv4pve-install-test-") as dest:
            proc = _run([os.path.join(tmp, "install.sh")], tmp, {
                "INSTALL_DIR": dest,
                "ALLOW_DIRTY_INSTALL": "yes",
            })
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("must be 0 or 1", proc.stderr)


@unittest.skipUnless(DARWIN, "release.sh is macOS-only")
class ReleaseGuardTests(unittest.TestCase):
    def test_release_refuses_missing_manifest(self):
        with tempfile.TemporaryDirectory(prefix="cv4pve-release-test-") as tmp:
            proc = _run([os.path.join(HERE, "release.sh")], HERE,
                        {"BUILD_DIR": tmp, "RELEASE_DRY_RUN": "1"})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("release-manifest is missing", proc.stderr)

    def test_invalid_dry_run_value_refused(self):
        with tempfile.TemporaryDirectory(prefix="cv4pve-release-test-") as tmp:
            proc = _run([os.path.join(HERE, "release.sh")], HERE,
                        {"BUILD_DIR": tmp, "RELEASE_DRY_RUN": "2"})
            self.assertNotEqual(proc.returncode, 0)
            self.assertIn("RELEASE_DRY_RUN must be 0 or 1", proc.stderr)

    def test_invalid_version_refused(self):
        tmp, _head = _temp_checkout(self, ["release.sh", "VERSION"])
        with open(os.path.join(tmp, "VERSION"), "w", encoding="utf-8") as fh:
            fh.write("v1.2\n")
        proc = _run([os.path.join(tmp, "release.sh")], tmp,
                    {"RELEASE_DRY_RUN": "1"})
        self.assertNotEqual(proc.returncode, 0)
        self.assertIn("VERSION", proc.stderr)


if __name__ == "__main__":
    unittest.main()
