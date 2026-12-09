#!/usr/bin/env python3
"""Keep the wrapped cv4pve-vdi app in step with upstream releases.

`make_vdi_app.py` wraps a binary that someone else has to supply. That supply
step is this script: it reads the latest Corsinvest release, downloads the
macOS asset for this machine, checks the zip and the Mach-O, rebuilds the
bundle with the release tag as its version and the repo's icon, installs it,
and records the tag and digest in upstream.lock.json. `make_vdi_app.py` reads
that lock for its default version, so Finder and the binary cannot disagree.
The icon is passed on every rebuild because upstream ships a bare binary with
no icon and `make_vdi_app.py` omits one from the bundle when not given one.

`--check` only reports; it never downloads or writes. A release that is
already both recorded in the lock and installed is not fetched again unless
the download is forced, and a latest release older than the wrapped one is
refused, because GitHub orders "latest" by creation time rather than version.
"""

import argparse
import contextlib
import fcntl
import hashlib
import http.client
import json
import os
import platform
import plistlib
import re
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile
import zlib

REPO = "Corsinvest/cv4pve-vdi"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = os.path.join(HERE, "upstream.lock.json")
README = os.path.join(HERE, "README.md")
VERSION_FILE = os.path.join(HERE, "VERSION")
ICON = os.path.join(HERE, "icon.svg")
INSTALLED_APP = os.path.join("/Applications", "cv4pve-vdi.app")
INSTALLED_PLIST = os.path.join(INSTALLED_APP, "Contents", "Info.plist")
UA = "cv4pve-tigervnc-upstream-sync"

# (asset name, Mach-O cputype). The asset name is what upstream publishes; the
# cputype is what the extracted binary must claim, so a mislabelled download
# fails here instead of at the first launch.
_ARCH = {
    "arm64": ("cv4pve-vdi-osx-arm64.zip", 0x0100000C),
    "x86_64": ("cv4pve-vdi-osx-x64.zip", 0x01000007),
}
_MACHO_64_LE = b"\xcf\xfa\xed\xfe"
_MH_EXECUTE = 2
_README_BULLET = re.compile(r"^- cv4pve-vdi [0-9]+(\.[0-9]+)+,", re.M)
_TAG = re.compile(r"^[0-9]+(\.[0-9]+){0,2}$")
# GitHub serves release assets from github.com and redirects to these hosts.
# urllib would also accept file:, ftp:, data: and cleartext http:, and its
# default opener follows redirects without re-checking, so both the initial
# URL and every redirect hop are validated against this boundary.
_ASSET_HOSTS = {"github.com", "objects.githubusercontent.com"}
_DOWNLOAD_HOSTS = _ASSET_HOSTS | {"release-assets.githubusercontent.com"}
# The macOS asset is about 175 MB. The cap is a further six-fold margin: a
# response larger than this is not a release asset this tool can use, and
# refusing it beats filling the temp filesystem streaming to EOF.
_MAX_ASSET_BYTES = 1 << 30
_TEMP_PREFIXES = ("VERSION.", "README.", "upstream.lock.")


class SyncError(Exception):
    pass


def _url_parts(url):
    """Split a URL for trust checks; a malformed port is a refused URL."""
    parts = urllib.parse.urlsplit(url)
    try:
        port = parts.port
    except ValueError:
        raise SyncError(f"refusing an untrusted URL: {url}")
    return parts, port


def _host_allowed(parts, port, hosts):
    return (parts.scheme == "https"
            and (parts.hostname or "").lower() in hosts
            and not parts.username and not parts.password
            and port in (None, 443))


class _RedirectGuard(urllib.request.HTTPRedirectHandler):
    """Revalidate every redirect hop against the same trust boundary.

    The default handler follows redirects to http, https, or ftp on any host,
    which would silently undo the initial URL check after the first 302.
    """

    def __init__(self, hosts):
        super().__init__()
        self._hosts = hosts

    def redirect_request(self, req, fp, code, msg, headers, newurl):
        parts, port = _url_parts(newurl)
        if not _host_allowed(parts, port, self._hosts):
            raise SyncError(f"refusing a redirect to {newurl}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def _open(url, headers, hosts, timeout):
    req = urllib.request.Request(url, headers=headers)
    opener = urllib.request.build_opener(_RedirectGuard(hosts))
    return opener.open(req, timeout=timeout)


def _get_json(url):
    with _open(url, {"User-Agent": UA,
                     "Accept": "application/vnd.github+json"},
               {"api.github.com"}, timeout=20) as resp:
        return json.load(resp)


def latest_release():
    """Return (tag, {asset name: download url}) for the newest release."""
    data = _get_json(API)
    if not isinstance(data, dict):
        raise SyncError(
            f"upstream release response is not a JSON object "
            f"({type(data).__name__})")
    tag = str(data.get("tag_name") or "").lstrip("v")
    if not _TAG.fullmatch(tag):
        raise SyncError(
            f"upstream tag is not one to three dot-separated integers: "
            f"{tag!r}")
    raw_assets = data.get("assets")
    if not isinstance(raw_assets, list):
        raise SyncError("upstream release has no assets list")
    assets = {}
    for entry in raw_assets:
        if not isinstance(entry, dict):
            continue
        name = entry.get("name")
        url = entry.get("browser_download_url")
        if isinstance(name, str) and isinstance(url, str) and name and url:
            assets[name] = url
    if not assets:
        raise SyncError("upstream release has no downloadable assets")
    return tag, assets


def _machine():
    """The machine's native architecture, not the one this Python runs as.

    On an Apple Silicon Mac a Python running under Rosetta reports x86_64,
    which would install the Intel build and record it in the lock.
    """
    machine = platform.machine()
    if machine == "x86_64" and sys.platform == "darwin":
        try:
            proc = subprocess.run(
                ["/usr/sbin/sysctl", "-n", "hw.optional.arm64"],
                capture_output=True, text=True, check=False)
        except OSError as exc:
            # Guessing x86_64 here would install the Intel build on Apple
            # Silicon and pin it in the lock, so detection failure is fatal.
            raise SyncError(
                f"cannot determine this Mac's native architecture: {exc}")
        if proc.returncode == 0 and proc.stdout.strip() == "1":
            return "arm64"
    return machine


def pick_asset(assets, machine=None):
    """Choose the macOS asset for this machine, or explain why there is none."""
    machine = machine or _machine()
    entry = _ARCH.get(machine)
    if entry is None:
        raise SyncError(f"no macOS asset for architecture {machine}")
    name, _cputype = entry
    url = assets.get(name)
    if not url:
        raise SyncError(f"upstream release is missing {name}")
    return name, url


def _check_asset_url(url, tag, name):
    """Refuse anything but this release's asset URL on a GitHub host.

    The URL comes from the release JSON, so it is input, not a constant.
    urllib dispatches file:, ftp:, data: and cleartext http: as happily as
    https:, and a cleartext download can be replaced in transit by any
    well-formed Mach-O that passes the structural checks. On github.com the
    path must name exactly this repo, this validated tag, and this asset;
    the signed objects host carries no readable path to check.
    """
    parts, port = _url_parts(url)
    host = (parts.hostname or "").lower()
    if not _host_allowed(parts, port, _ASSET_HOSTS):
        raise SyncError(f"refusing an untrusted download URL: {url}")
    if host == "github.com" and parts.path != (
            f"/{REPO}/releases/download/v{tag}/{name}"):
        raise SyncError(f"refusing an untrusted download URL: {url}")


def read_lock():
    try:
        with open(LOCK, encoding="utf-8") as fh:
            data = json.load(fh)
    except FileNotFoundError:
        return {}
    except (OSError, ValueError) as exc:
        raise SyncError(f"cannot read {os.path.basename(LOCK)}: {exc}")
    if not isinstance(data, dict):
        raise SyncError(f"{os.path.basename(LOCK)} is not a JSON object")
    return data


def write_lock(data):
    """Publish the lock as JSON, atomically."""
    _replace_text(LOCK, json.dumps(data, indent=2, sort_keys=True) + "\n",
                  "upstream.lock")


def _replace_text(path, text, what):
    """Write a file through a temp sibling so an interruption cannot truncate it.

    mkstemp creates the temp file 0600, so the destination's mode is carried
    over explicitly; otherwise a sync would make tracked files owner-only.
    The temp file is removed on any failure, including an interrupt, and the
    parent directory is fsynced after the rename so the rename itself is
    durable.
    """
    directory = os.path.dirname(path) or HERE
    try:
        mode = stat.S_IMODE(os.stat(path).st_mode)
    except OSError:
        mode = 0o644
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=what + ".", suffix=".tmp")
    try:
        os.fchmod(fd, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        dir_fd = os.open(directory, os.O_RDONLY)
        try:
            os.fsync(dir_fd)
        finally:
            os.close(dir_fd)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise SyncError(f"cannot write {os.path.basename(path)}: {exc}")
    except BaseException:
        with contextlib.suppress(OSError):
            os.close(fd)
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise


def _sha256_file(path):
    hasher = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            hasher.update(chunk)
    return hasher.hexdigest()


def _download(url, dest):
    hasher = hashlib.sha256()
    total = 0
    try:
        with _open(url, {"User-Agent": UA}, _DOWNLOAD_HOSTS,
                   timeout=120) as resp, open(dest, "wb") as out:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                total += len(chunk)
                if total > _MAX_ASSET_BYTES:
                    raise SyncError(
                        f"download exceeds {_MAX_ASSET_BYTES} bytes; "
                        "refusing to continue")
                hasher.update(chunk)
                out.write(chunk)
    except (OSError, http.client.HTTPException) as exc:
        raise SyncError(f"download failed: {exc}")
    return hasher.hexdigest()


def _extract_binary(zip_path, dest_dir, machine=None):
    """Extract the one cv4pve-vdi executable and prove it is the right arch."""
    machine = machine or _machine()
    _name, cputype = _ARCH.get(machine, ("", None))
    try:
        with zipfile.ZipFile(zip_path) as zf:
            members = [n for n in zf.namelist()
                       if os.path.basename(n) == "cv4pve-vdi"
                       and not n.endswith("/")]
            if len(members) != 1:
                raise SyncError(
                    "expected one cv4pve-vdi executable in the zip, "
                    f"found {len(members)}")
            info = zf.getinfo(members[0])
            if info.file_size > _MAX_ASSET_BYTES:
                raise SyncError(
                    "the cv4pve-vdi member declares "
                    f"{info.file_size} bytes; refusing to extract it")
            # extract() CRC-checks the member as it writes it, so no separate
            # testzip() pass over the whole archive is needed.
            out = zf.extract(members[0], dest_dir)
    except zipfile.BadZipFile as exc:
        raise SyncError(f"upstream asset is not a zip: {exc}")
    except (RuntimeError, EOFError, struct.error, zlib.error,
            zipfile.LargeZipFile) as exc:
        raise SyncError(f"cannot extract the upstream zip: {exc}")
    os.chmod(out, 0o755)
    with open(out, "rb") as fh:
        header = fh.read(16)
    if len(header) != 16 or header[:4] != _MACHO_64_LE:
        raise SyncError("the extracted cv4pve-vdi is not a 64-bit Mach-O")
    if cputype is None or struct.unpack("<I", header[4:8])[0] != cputype:
        raise SyncError(
            "the extracted cv4pve-vdi does not match this machine's "
            f"architecture ({machine})")
    if struct.unpack("<I", header[12:16])[0] != _MH_EXECUTE:
        raise SyncError(
            "the extracted cv4pve-vdi is not an executable Mach-O")
    return out


def fetch_locked_binary(build_dir, version):
    """Download the asset pinned in the lock into build_dir.

    Returns the extracted cv4pve-vdi binary path. build.sh calls this so the
    download, hash check, and extraction live in one tested place instead of
    a second copy in shell. Raises SyncError on any mismatch with the lock
    or the requested version; writes only inside build_dir (cache/ and
    binary/ subdirectories).
    """
    lock = read_lock()
    tag = lock.get("tag")
    name = lock.get("asset")
    url = lock.get("url")
    want = lock.get("asset_sha256")
    if not (isinstance(tag, str) and _same_tag(tag, version)):
        raise SyncError(
            f"upstream.lock.json pins {tag!r}, not {version!r}; "
            "run ./sync_upstream.py first")
    if not (name and url and want):
        raise SyncError(
            "upstream.lock.json is missing asset, url, or asset_sha256")
    # The lock is data, not instructions: validate its fields by type and
    # shape before any of them becomes a path or a comparison. _download
    # truncates its destination, so a traversal asset name must never reach
    # it, on any allowed host.
    if not isinstance(name, str) or not isinstance(url, str) \
            or not isinstance(want, str):
        raise SyncError(
            "upstream.lock.json asset, url, and asset_sha256 must be strings")
    if name in ("", ".", "..") or os.path.basename(name) != name:
        raise SyncError(
            f"upstream.lock.json asset is not a bare filename: {name!r}")
    if len(want) != 64 or any(c not in "0123456789abcdef" for c in want):
        raise SyncError(
            "upstream.lock.json asset_sha256 is not a SHA-256 digest")
    _check_asset_url(url, tag, name)
    cache_dir = os.path.join(build_dir, "cache")
    if os.path.islink(cache_dir):
        raise SyncError(f"cache directory is a symbolic link: {cache_dir}")
    os.makedirs(cache_dir, exist_ok=True)
    if os.path.islink(cache_dir):
        raise SyncError(f"cache directory is a symbolic link: {cache_dir}")
    zip_path = os.path.join(cache_dir, name)
    # Download into a private temp file created inside cache_dir, then rename
    # into place and re-hash the final path. A pre-planted symlink at
    # zip_path is replaced by the rename itself, never followed, and a swap
    # between download and rename is caught by the re-hash.
    tmp_fd, tmp_path = tempfile.mkstemp(dir=cache_dir)
    os.close(tmp_fd)
    try:
        digest = _download(url, tmp_path)
        if digest != want:
            raise SyncError(
                f"downloaded asset sha256 {digest} does not match "
                f"the lock ({want})")
        os.replace(tmp_path, zip_path)
    finally:
        if os.path.exists(tmp_path):
            os.unlink(tmp_path)
    if _sha256_file(zip_path) != want:
        raise SyncError(
            f"downloaded asset sha256 {_sha256_file(zip_path)} does not "
            f"match the lock ({want})")
    out_dir = os.path.join(build_dir, "binary")
    if os.path.islink(out_dir):
        raise SyncError(f"binary directory is a symbolic link: {out_dir}")
    os.makedirs(out_dir, exist_ok=True)
    if os.path.islink(out_dir):
        raise SyncError(f"binary directory is a symbolic link: {out_dir}")
    return _extract_binary(zip_path, out_dir)


def _readme_text():
    """The README text, once its requirement bullet is proven to be singular.

    Split out so main() can preflight the bullet before downloading and
    rebuilding: a cosmetic README problem should abort before the app is
    replaced, not after a successful install.
    """
    try:
        with open(README, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise SyncError(f"cannot read {os.path.basename(README)}: {exc}")
    if len(_README_BULLET.findall(text)) != 1:
        raise SyncError(
            "the README requirement bullet for cv4pve-vdi is missing or "
            "duplicated")
    return text


def update_readme(tag):
    """Point the requirement bullet at the release that is now wrapped."""
    text = _readme_text()
    text = _README_BULLET.sub(lambda _m: f"- cv4pve-vdi {tag},", text, count=1)
    # Rewrite through a temp file: a truncating in-place write interrupted by
    # ENOSPC or a signal leaves a tracked file half-written, and the next run
    # then refuses to update because the bullet no longer matches once.
    _replace_text(README, text, "README")


def rebuild(binary, tag):
    """Build and install the bundle through the tool that owns that contract."""
    if not os.path.isfile(ICON):
        raise SyncError(
            f"the bundle icon is missing: {ICON}; a rebuild without it would "
            "replace the installed app's icon with a generic one")
    if ICON.endswith(".svg") and shutil.which("magick") is None:
        raise SyncError(
            "ImageMagick (magick) is required to build the bundle icon from "
            "icon.svg but was not found in PATH; install ImageMagick or "
            "replace icon.svg with an .icns or .png")
    cmd = [sys.executable, os.path.join(HERE, "make_vdi_app.py"),
           "--binary", binary, "--icon", ICON, "--version", tag, "--install"]
    try:
        proc = subprocess.run(cmd, capture_output=True, text=True, check=False,
                              timeout=900)
    except subprocess.TimeoutExpired:
        raise SyncError("make_vdi_app.py did not finish within 15 minutes")
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise SyncError(
            detail[-1] if detail
            else f"make_vdi_app.py exited {proc.returncode}")
    # The builder reports quarantined binaries and recovered swaps as warnings
    # on the success path; dropping them hides the one fix the operator needs.
    if proc.stderr:
        sys.stderr.write(proc.stderr)


def _parse_tag(tag):
    """A tag as a three-part tuple, so 1.8 and 1.8.0 compare equal."""
    parts = tuple(int(part) for part in tag.split("."))
    return parts + (0,) * (3 - len(parts))


def _same_tag(first, second):
    """Tag equality in semantic form; unparsable values compare as strings."""
    if (isinstance(first, str) and isinstance(second, str)
            and _TAG.fullmatch(first) and _TAG.fullmatch(second)):
        return _parse_tag(first) == _parse_tag(second)
    return first == second


def _version_file_value():
    """The tag in VERSION, or None when it cannot be read as one."""
    try:
        with open(VERSION_FILE, encoding="utf-8") as fh:
            value = fh.read().strip()
    except (OSError, ValueError):
        return None
    return value or None


def installed_tag():
    """The version in the installed bundle's plist, or None if it is absent."""
    try:
        with open(INSTALLED_PLIST, "rb") as fh:
            plist = plistlib.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(plist, dict):
        return None
    value = plist.get("CFBundleShortVersionString")
    return value if isinstance(value, str) and value else None


def _installed_binary_ok():
    """Whether the installed executable is present and is this arch's Mach-O.

    A current-version plist over a deleted or replaced binary must not count
    as current, or the skip would never heal it.
    """
    exe = os.path.join(INSTALLED_APP, "Contents", "MacOS", "cv4pve-vdi")
    if not os.path.isfile(exe) or not os.access(exe, os.X_OK):
        return False
    try:
        entry = _ARCH.get(_machine())
    except SyncError:
        return False
    if entry is None:
        return False
    _name, cputype = entry
    try:
        with open(exe, "rb") as fh:
            header = fh.read(16)
    except OSError:
        return False
    return (len(header) == 16 and header[:4] == _MACHO_64_LE
            and struct.unpack("<I", header[4:8])[0] == cputype
            and struct.unpack("<I", header[12:16])[0] == _MH_EXECUTE)


def _acquire_sync_lock():
    """Take the exclusive sync lock, sweeping stale own temp files first.

    Two overlapping runs could interleave install and record writes and
    leave the three repo files naming different tags. The lock file lives
    beside the lock it protects; holding it makes the startup sweep of our
    own temp prefixes safe.
    """
    directory = os.path.dirname(LOCK) or HERE
    fd = os.open(os.path.join(directory, ".sync.lock"),
                 os.O_CREAT | os.O_APPEND | os.O_RDWR)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except BlockingIOError:
        os.close(fd)
        raise SyncError("another sync_upstream.py run is already in progress")
    for entry in os.listdir(directory):
        if entry.startswith(_TEMP_PREFIXES) and entry.endswith(".tmp"):
            with contextlib.suppress(OSError):
                os.unlink(os.path.join(directory, entry))
    return fd


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true",
        help="report the upstream release without changing anything")
    parser.add_argument(
        "--force", action="store_true",
        help="download and rebuild even when the lock names the latest release")
    args = parser.parse_args(argv)
    lock_fd = None
    try:
        tag, assets = latest_release()
        locked = read_lock()
        locked_tag = locked.get("tag")
        if locked_tag is not None and not (
                isinstance(locked_tag, str) and _TAG.fullmatch(locked_tag)):
            raise SyncError(
                f"the tag recorded in {os.path.basename(LOCK)} is "
                f"malformed: {locked_tag!r}")
        installed = installed_tag()
        is_current = (_same_tag(locked_tag, tag)
                      and _same_tag(installed, tag)
                      and _installed_binary_ok())
        if args.check:
            print(f"upstream: {tag} {'current' if is_current else 'available'} "
                  f"(wrapped {locked_tag or 'nothing'}, "
                  f"installed {installed or 'nothing'})")
            return 0
        lock_fd = _acquire_sync_lock()
        # Re-read under the lock: another run may have finished between the
        # check above and acquiring it.
        locked = read_lock()
        locked_tag = locked.get("tag")
        if locked_tag is not None and not (
                isinstance(locked_tag, str) and _TAG.fullmatch(locked_tag)):
            raise SyncError(
                f"the tag recorded in {os.path.basename(LOCK)} is "
                f"malformed: {locked_tag!r}")
        installed = installed_tag()
        is_current = (_same_tag(locked_tag, tag)
                      and _same_tag(installed, tag)
                      and _installed_binary_ok())
        # /releases/latest is ordered by creation time, not version, so a
        # hotfix cut from an older branch can arrive as "latest". Installing it
        # would downgrade the app and record the downgrade as an update. The
        # floor is the newest tag any record names, so an interrupt after the
        # install but before the lock write cannot reopen the downgrade path.
        if not args.force:
            floor = None
            for candidate in (locked_tag, installed, _version_file_value()):
                if (isinstance(candidate, str) and _TAG.fullmatch(candidate)
                        and (floor is None
                             or _parse_tag(candidate) > _parse_tag(floor))):
                    floor = candidate
            if floor is not None and _parse_tag(tag) < _parse_tag(floor):
                raise SyncError(
                    f"upstream latest {tag} is older than {floor}; "
                    "use --force to downgrade")
        # The lock alone is not proof the app is there: a fresh clone carries
        # the lock but no bundle, and deleting the app leaves the same state.
        if is_current and not args.force:
            # Lock and bundle agree; records may still lag if a previous run
            # failed after the install, so reconcile VERSION and README too.
            if _version_file_value() != tag:
                _replace_text(VERSION_FILE, tag + "\n", "VERSION")
            update_readme(tag)
            print(f"upstream: already at {tag}")
            return 0
        _readme_text()
        name, url = pick_asset(assets)
        _check_asset_url(url, tag, name)
        with tempfile.TemporaryDirectory(prefix="cv4pve-sync.") as work:
            zip_path = os.path.join(work, name)
            digest = _download(url, zip_path)
            binary = _extract_binary(zip_path, work)
            binary_digest = _sha256_file(binary)
            if _same_tag(locked_tag, tag) and locked.get("asset") == name:
                recorded_zip = locked.get("asset_sha256")
                recorded_binary = locked.get("binary_sha256")
                if not recorded_zip and not recorded_binary and not args.force:
                    raise SyncError(
                        f"the lock records {tag} without a digest; use "
                        "--force to accept this download")
                if recorded_binary and recorded_binary != binary_digest:
                    raise SyncError(
                        f"{tag} was re-published with a different binary "
                        f"digest: {recorded_binary} != {binary_digest}")
                if (not recorded_binary and recorded_zip
                        and recorded_zip != digest):
                    raise SyncError(
                        f"{tag} was re-published with a different digest: "
                        f"{recorded_zip} != {digest}")
            rebuild(binary, tag)
        actual = installed_tag()
        if not _same_tag(actual, tag):
            raise SyncError(
                f"the installed app reports {actual or 'nothing'}, expected "
                f"{tag}; nothing was recorded")
        # The lock is the source of truth about what was installed, so it is
        # written first. A failed VERSION or README write leaves the lock and
        # the app agreeing and is reconciled by the next run.
        write_lock({"repo": REPO, "tag": tag, "asset": name,
                    "asset_sha256": digest, "binary_sha256": binary_digest,
                    "url": url})
        _replace_text(VERSION_FILE, tag + "\n", "VERSION")
        update_readme(tag)
        print(f"upstream: updated to {tag} (sha256 {digest[:12]})")
        return 0
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except (SyncError, OSError, ValueError,
            http.client.HTTPException) as exc:
        print(f"error: {' '.join(str(exc).split())}", file=sys.stderr)
        return 2
    finally:
        if lock_fd is not None:
            os.close(lock_fd)


if __name__ == "__main__":
    sys.exit(main())
