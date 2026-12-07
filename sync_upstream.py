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
import hashlib
import http.client
import json
import os
import platform
import plistlib
import re
import struct
import subprocess
import sys
import tempfile
import urllib.parse
import urllib.request
import zipfile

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
_README_BULLET = re.compile(r"^- cv4pve-vdi [0-9]+(\.[0-9]+)+,", re.M)
_TAG = re.compile(r"^[0-9]+(\.[0-9]+){1,2}$")
# GitHub serves release assets from github.com and redirects to this host.
# urllib would also accept file:, ftp:, data: and cleartext http:, so the URL
# taken from the release JSON is checked before it reaches the downloader.
_ASSET_HOSTS = {"github.com", "objects.githubusercontent.com"}


class SyncError(Exception):
    pass


def _get_json(url):
    req = urllib.request.Request(
        url, headers={"User-Agent": UA, "Accept": "application/vnd.github+json"})
    with urllib.request.urlopen(req, timeout=20) as resp:
        return json.load(resp)


def latest_release():
    """Return (tag, {asset name: download url}) for the newest release."""
    data = _get_json(API)
    if not isinstance(data, dict):
        raise SyncError(
            f"upstream release response is not a JSON object "
            f"({type(data).__name__})")
    tag = str(data.get("tag_name") or "").lstrip("v")
    if not _TAG.match(tag):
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
                ["sysctl", "-n", "hw.optional.arm64"],
                capture_output=True, text=True, check=False)
        except OSError:
            return machine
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


def _check_asset_url(url):
    """Refuse anything but HTTPS from the hosts GitHub serves assets from.

    The URL comes from the release JSON, so it is input, not a constant.
    urllib dispatches file:, ftp:, data: and cleartext http: as happily as
    https:, and a cleartext download can be replaced in transit by any
    well-formed Mach-O that passes the structural checks.
    """
    parts = urllib.parse.urlsplit(url)
    host = (parts.hostname or "").lower()
    if parts.scheme != "https" or host not in _ASSET_HOSTS:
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
    """Publish the lock atomically, with a unique temp name and a flush.

    A fixed "<lock>.tmp" lets two concurrent syncs interleave writes on the
    same path, and an unflushed rename can publish a zero-length file that
    read_lock() then refuses forever.
    """
    fd, tmp = tempfile.mkstemp(dir=os.path.dirname(LOCK) or HERE,
                               prefix="upstream.lock.", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, LOCK)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise SyncError(f"cannot write {os.path.basename(LOCK)}: {exc}")


def _replace_text(path, text, what):
    """Write a file through a temp sibling so an interruption cannot truncate it."""
    directory = os.path.dirname(path) or HERE
    fd, tmp = tempfile.mkstemp(dir=directory, prefix=what + ".", suffix=".tmp")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except OSError as exc:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise SyncError(f"cannot write {os.path.basename(path)}: {exc}")


def write_version(tag):
    """Keep the repo's own release number on the release that is wrapped."""
    _replace_text(VERSION_FILE, tag + "\n", "VERSION")


def _download(url, dest):
    hasher = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, \
                open(dest, "wb") as out:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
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
            bad = zf.testzip()
            if bad:
                raise SyncError(f"corrupt member in the upstream zip: {bad}")
            members = [n for n in zf.namelist()
                       if os.path.basename(n) == "cv4pve-vdi"
                       and not n.endswith("/")]
            if len(members) != 1:
                raise SyncError(
                    "expected one cv4pve-vdi executable in the zip, "
                    f"found {len(members)}")
            out = zf.extract(members[0], dest_dir)
    except zipfile.BadZipFile as exc:
        raise SyncError(f"upstream asset is not a zip: {exc}")
    except RuntimeError as exc:
        raise SyncError(f"cannot extract the upstream zip: {exc}")
    os.chmod(out, 0o755)
    with open(out, "rb") as fh:
        header = fh.read(8)
    if len(header) != 8 or header[:4] != _MACHO_64_LE:
        raise SyncError("the extracted cv4pve-vdi is not a 64-bit Mach-O")
    if cputype is None or struct.unpack("<I", header[4:8])[0] != cputype:
        raise SyncError(
            "the extracted cv4pve-vdi does not match this machine's "
            f"architecture ({machine})")
    return out


def update_readme(tag):
    """Point the requirement bullet at the release that is now wrapped."""
    try:
        with open(README, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        raise SyncError(f"cannot read {os.path.basename(README)}: {exc}")
    if len(_README_BULLET.findall(text)) != 1:
        raise SyncError(
            "the README requirement bullet for cv4pve-vdi is missing or "
            "duplicated")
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
    return tuple(int(part) for part in tag.split("."))


def installed_tag():
    """The version in the installed bundle's plist, or None if it is absent."""
    try:
        with open(INSTALLED_PLIST, "rb") as fh:
            plist = plistlib.load(fh)
    except (OSError, ValueError):
        return None
    value = plist.get("CFBundleShortVersionString")
    return value if isinstance(value, str) and value else None


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--check", action="store_true",
        help="report the upstream release without changing anything")
    parser.add_argument(
        "--force", action="store_true",
        help="download and rebuild even when the lock names the latest release")
    args = parser.parse_args(argv)
    try:
        tag, assets = latest_release()
        locked = read_lock()
        locked_tag = locked.get("tag")
        installed = installed_tag()
        if args.check:
            current = locked_tag == tag and installed == tag
            print(f"upstream: {tag} {'current' if current else 'available'} "
                  f"(wrapped {locked_tag or 'nothing'}, "
                  f"installed {installed or 'nothing'})")
            return 0
        # /releases/latest is ordered by creation time, not version, so a
        # hotfix cut from an older branch can arrive as "latest". Installing it
        # would downgrade the app and record the downgrade as an update.
        if (not args.force and isinstance(locked_tag, str)
                and _TAG.match(locked_tag) and _parse_tag(tag)
                < _parse_tag(locked_tag)):
            raise SyncError(
                f"upstream latest {tag} is older than the wrapped "
                f"{locked_tag}; use --force to downgrade")
        # The lock alone is not proof the app is there: a fresh clone carries
        # the lock but no bundle, and deleting the app leaves the same state.
        if locked_tag == tag and installed == tag and not args.force:
            # The lock and the bundle agree; the README may still lag if a
            # previous run failed after the install, so reconcile it too.
            update_readme(tag)
            print(f"upstream: already at {tag}")
            return 0
        name, url = pick_asset(assets)
        _check_asset_url(url)
        with tempfile.TemporaryDirectory(prefix="cv4pve-sync.") as work:
            zip_path = os.path.join(work, name)
            digest = _download(url, zip_path)
            if locked_tag == tag and locked.get("asset") == name:
                recorded = locked.get("asset_sha256")
                if not recorded and not args.force:
                    raise SyncError(
                        f"the lock records {tag} without a digest; use "
                        "--force to accept this download")
                if recorded and recorded != digest:
                    raise SyncError(
                        f"{tag} was re-published with a different digest: "
                        f"{recorded} != {digest}")
            binary = _extract_binary(zip_path, work)
            rebuild(binary, tag)
        # The lock is the source of truth about what was installed, so it is
        # written before the README. A failed README leaves the app and the
        # lock agreeing and is reconciled by the next run's current branch.
        write_version(tag)
        write_lock({"repo": REPO, "tag": tag, "asset": name,
                    "asset_sha256": digest, "url": url})
        update_readme(tag)
        print(f"upstream: updated to {tag} (sha256 {digest[:12]})")
        return 0
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 130
    except (SyncError, OSError, ValueError,
            http.client.HTTPException) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
