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

`--check` only reports; it never downloads or writes. A tag already in the
lock is not fetched again unless the download is forced, which keeps a routine
check free of network traffic beyond the release metadata.
"""

import argparse
import hashlib
import json
import os
import platform
import re
import struct
import subprocess
import sys
import tempfile
import urllib.request
import zipfile

REPO = "Corsinvest/cv4pve-vdi"
API = f"https://api.github.com/repos/{REPO}/releases/latest"
HERE = os.path.dirname(os.path.abspath(__file__))
LOCK = os.path.join(HERE, "upstream.lock.json")
README = os.path.join(HERE, "README.md")
ICON = os.path.join(HERE, "icon.svg")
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
    assets = {
        a.get("name"): a.get("browser_download_url")
        for a in data.get("assets", [])
        if a.get("name") and a.get("browser_download_url")
    }
    if not tag or not assets:
        raise SyncError("upstream release has no tag or downloadable assets")
    return tag, assets


def pick_asset(assets, machine=None):
    """Choose the macOS asset for this machine, or explain why there is none."""
    machine = machine or platform.machine()
    entry = _ARCH.get(machine)
    if entry is None:
        raise SyncError(f"no macOS asset for architecture {machine}")
    name, _cputype = entry
    url = assets.get(name)
    if not url:
        raise SyncError(f"upstream release is missing {name}")
    return name, url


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
    tmp = LOCK + ".tmp"
    try:
        with open(tmp, "w", encoding="utf-8") as fh:
            json.dump(data, fh, indent=2, sort_keys=True)
            fh.write("\n")
        os.replace(tmp, LOCK)
    except OSError as exc:
        raise SyncError(f"cannot write {os.path.basename(LOCK)}: {exc}")


def _download(url, dest):
    hasher = hashlib.sha256()
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=120) as resp, \
                open(dest, "wb") as out:
            for chunk in iter(lambda: resp.read(1 << 20), b""):
                hasher.update(chunk)
                out.write(chunk)
    except OSError as exc:
        raise SyncError(f"download failed: {exc}")
    return hasher.hexdigest()


def _extract_binary(zip_path, dest_dir, machine=None):
    """Extract the one cv4pve-vdi executable and prove it is the right arch."""
    machine = machine or platform.machine()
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
    text = _README_BULLET.sub(f"- cv4pve-vdi {tag},", text, count=1)
    try:
        with open(README, "w", encoding="utf-8") as fh:
            fh.write(text)
    except OSError as exc:
        raise SyncError(f"cannot write {os.path.basename(README)}: {exc}")


def rebuild(binary, tag):
    """Build and install the bundle through the tool that owns that contract."""
    if not os.path.isfile(ICON):
        raise SyncError(
            f"the bundle icon is missing: {ICON}; a rebuild without it would "
            "replace the installed app's icon with a generic one")
    cmd = [sys.executable, os.path.join(HERE, "make_vdi_app.py"),
           "--binary", binary, "--icon", ICON, "--version", tag, "--install"]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    if proc.returncode != 0:
        detail = (proc.stderr or proc.stdout or "").strip().splitlines()
        raise SyncError(
            detail[-1] if detail
            else f"make_vdi_app.py exited {proc.returncode}")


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
        if args.check:
            state = "current" if locked.get("tag") == tag else "available"
            print(f"upstream: {tag} {state} "
                  f"(wrapped {locked.get('tag') or 'nothing'})")
            return 0
        if locked.get("tag") == tag and not args.force:
            print(f"upstream: already at {tag}")
            return 0
        name, url = pick_asset(assets)
        with tempfile.TemporaryDirectory(prefix="cv4pve-sync.") as work:
            zip_path = os.path.join(work, name)
            digest = _download(url, zip_path)
            if (locked.get("tag") == tag and locked.get("asset_sha256")
                    and locked["asset_sha256"] != digest):
                raise SyncError(
                    f"{tag} was re-published with a different digest: "
                    f"{locked['asset_sha256']} != {digest}")
            binary = _extract_binary(zip_path, work)
            rebuild(binary, tag)
        update_readme(tag)
        write_lock({"repo": REPO, "tag": tag, "asset": name,
                    "asset_sha256": digest, "url": url})
        print(f"upstream: updated to {tag} (sha256 {digest[:12]})")
        return 0
    except (SyncError, OSError, ValueError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
