# cv4pve-tigervnc

cv4pve-vdi launches whatever you put in its Viewer path and hands it one
argument: the path to a `.vv` file it just wrote for `remote-viewer`.
`remote-viewer` has no maintained macOS build, so this script stands in as the
viewer. It reads the `.vv`, throws it away, and starts TigerVNC against
cv4pve-vdi's local WebSocket bridge.

cv4pve-vdi is a [Corsinvest](https://github.com/Corsinvest/cv4pve-vdi) app for
opening Proxmox VE consoles. This repo holds only the macOS viewer shim. It is
not affiliated with Corsinvest or Proxmox.

## Requirements

- [TigerVNC](https://www.tigervnc.org/) for macOS. Verified against 1.16.2.
- cv4pve-vdi 1.8.1, the release whose `.vv` writer this matches. The `.vv`
  fields are unchanged in `Corsinvest.ProxmoxVE.Api.Extension` 9.2.6, so the
  wrapper works with a build that carries it too.
- Python 3. Stdlib only, nothing to install. Verified on the macOS system
  Python 3.9.6.
- ImageMagick (`magick` in `PATH`), only for rebuilding the bundle icon from
  `icon.svg` during a sync. The sync checks for it at rebuild time, after
  downloading, and stops with a clear error when it is missing. Used on its
  own, `make_vdi_app.py` needs no ImageMagick for an `.icns` or `.png` icon.

## Setup

```sh
chmod +x cv4pve_tigervnc_wrapper.py
```

There is also a standalone launcher, `pve_console.py`, that opens a console
without cv4pve-vdi at all:

```sh
./pve_console.py --host pve.lan --node pve --vmid 101
```

It mints the one-time ticket over SSH (root key access to the host), bridges
the websocket itself, and runs the wrapper. The bridge relays both directions
until the viewer exits and closes the viewer's socket the moment the session
ends, so no window is left painting a dead console. TLS certificate validation
is on by default; pass `--insecure` for a self-signed host (the root session
cookie then rides an unvalidated connection).

When PVE drops the session, the launcher mints a fresh ticket and opens a new
console rather than leaving a dead window on screen. Pass `--no-reconnect` for
the previous single-session behavior. See [Reconnect](#reconnect).


Then in cv4pve-vdi, under Settings → Launchers:

1. Set Viewer path to the absolute path of `cv4pve_tigervnc_wrapper.py`.
2. Under Protocols, turn SPICE off and leave VNC on. TigerVNC speaks VNC, and
   the wrapper rejects a SPICE `.vv` rather than pretending otherwise.
3. Leave TLS certificate validation on. Nothing here needs it off.

If TigerVNC is somewhere other than `/Applications`, point
`CV4PVE_TIGERVNC_VIEWER` at the binary. cv4pve-vdi passes its own environment
down, so export it before launching cv4pve-vdi, or set it in a
`LaunchServices`-visible way.

## Updating the wrapped app

`sync_upstream.py` keeps the bundled cv4pve-vdi in step with its upstream
release. `--check` reports the newest tag and the one that is wrapped, without
downloading anything:

```sh
./sync_upstream.py --check
```

Run it with no arguments to download the macOS build for this machine, check
the zip and the binary's architecture, rebuild the bundle, install it in
`/Applications`, and record the tag and the asset's SHA-256 in
`upstream.lock.json`. The rebuild passes the release tag as the bundle
version, so it names the binary that is actually inside, and the lock then
records that tag. `VERSION` is written in the same run, as the repo's
release number and the fallback a copied-around `make_vdi_app.py` uses when
no valid lock tag is present. The rebuild passes `icon.svg`, so a sync cannot
replace the app icon with the generic one; replace that file to use a
different icon.

A release is skipped only when both the lock and the installed bundle name it,
so a fresh clone and a deleted app both install. A latest release older than
the wrapped one is refused, because GitHub orders "latest" by creation time
rather than version. `--force` re-downloads and accepts a tag whose digest is
not yet recorded. For the recorded asset, a re-published tag whose extracted
binary digest changed is refused, even with `--force` (edit the lock by hand
to override it deliberately); a re-packaged zip containing the same binary is
accepted and its new zip digest recorded. The lock records one asset, the
build for the machine that last synced, so switching architecture starts a
new trust-on-first-use pin for that asset. The lock
is a record of what was installed and a tripwire for a re-published tag, not a
signature: the binary is checked for shape and architecture, not for an
upstream signature. The install step normally needs no `sudo`; running the
sync as root would leave root-owned files in the repository.

### Building, installing, and releasing the bundle

Three scripts split the same work sync does into package, install, and
publish steps, mirroring the sequence used in other repos on this machine:

```sh
./build.sh    # package only; never touches /Applications
./install.sh  # verified replacement in /Applications, then relaunch
./release.sh  # tag v$VERSION and publish the packaged zip to GitHub
```

`build.sh` wraps the pinned upstream binary from `upstream.lock.json`
(downloaded into `$BUILD_DIR/cache`, `.build/cache` by default, and
hash-checked through `sync_upstream.py` itself) using the current
`VERSION`. It writes the bundle and a zip plus a `release-manifest`
(artifact, version, SHA-256, source commit, dirty flag, and binary source)
into `$BUILD_DIR` (`.build/` by default). Point `CV4PVE_VDI_BINARY` at a
prebuilt `cv4pve-vdi` executable to wrap a local
build instead, for example a `dotnet publish` of a cv4pve-vdi checkout.

`install.sh` refuses a dirty checkout unless `ALLOW_DIRTY_INSTALL=1`, verifies
the manifest, the zip hash, the bundle metadata, and the signature, quits a
running copy gracefully, swaps the bundle in through `make_vdi_app.py`, and
relaunches it. `INSTALL_DIR` and `BUILD_DIR` override the defaults.

`release.sh` requires a clean tree whose HEAD matches the manifest and
whose recorded source is the pinned `upstream:$VERSION` build, verifies
the packaged bundle again, takes the notes from the `CHANGELOG.md` section for
`VERSION`, refuses a draft or prerelease release outright and an already
published release that already carries the asset (a published release
missing the asset is resumed by uploading it), pushes only the
`v$VERSION` tag, and creates the GitHub release with the zip attached.
`RELEASE_DRY_RUN=1` runs every check and stops before pushing anything.

Version means the wrapped upstream release here: `sync_upstream.py` rewrites
`VERSION` on each sync, and the release tag comes from it. A wrapper-only
change therefore cannot re-release the same version, and moving `VERSION`
by hand does not make one publishable with these scripts: the pinned build
requires `VERSION` to match the `upstream.lock.json` tag, and `release.sh`
requires an `upstream:$VERSION` source, so a `CV4PVE_VDI_BINARY` override
build can be installed locally but not published. A hand-moved `VERSION`
is still the sync floor, so the next sync will refuse to downgrade over it
without `--force`.

## What the wrapper does

cv4pve-vdi writes this, from `RemoteViewerHelper.CreateVncWebSocketBridgeAsync`:

```ini
[virt-viewer]
type=vnc
host=127.0.0.1
port=49312
password=<8 random chars>:PVEVNC:<hex ts>:<user>:<path>:<port>::<RSA signature>
title=VNC: VM 100
delete-this-file=1
```

The bridge listens on an ephemeral local port, not a `59xx` display port.

The `password=` value is the whole ticket, and PVE builds it in two pieces.
`PVE::API2::Nodes.pm` generates an 8-character VNC password, prepends it to the
RSA ticket, and hands the pair to the API. Only those first 8 bytes are the
VncAuth secret, which is what TigerVNC needs. The steps:

1. Parse the `.vv` and check every field against that exact shape.
2. Delete the `.vv`. This happens right after reading it into memory and before
   validation, so a rejected connection leaves no ticket on disk either.
3. Write the password file: the first 8 ticket bytes through DES with the VNC
   obfuscation key, the same output `vncpasswd` produces. Mode 0600, from
   `mkstemp`.
4. Launch the viewer:

   ```
   vncviewer -passwd <password-file> -SecurityTypes VncAuth -Shared \
     -ReconnectOnError=0 127.0.0.1::49312
   ```

   The double colon matters. TigerVNC reads `host:N` as display `N` and adds
   5900, and reads `host::N` as literal port `N`
   (`common/network/TcpSocket.cxx`, `getHostAndPort`). The bridge port is
   ephemeral, so it has to be the port form.
5. Wait for the viewer, then delete the password file.

One gap no process can close: a `SIGKILL` between launch and exit skips the
cleanup and leaves the 8 obfuscated bytes on disk. They are mode 0600, and the
ticket they encode is one-time and already spent, so the file is worth nothing
once the session is over. `kill -TERM` and normal exit are both covered.

The wrapper has to stay alive for the whole session. cv4pve-vdi's
`RemoteViewerService` disposes the bridge when the process it launched exits,
so a wrapper that exits after spawning the viewer would take the console down
with it. `SIGTERM`, `SIGINT`, and `SIGHUP` are turned into a `SystemExit` of
128+N so the password file gets removed on that path too, and a viewer still
running at that point is terminated first: a dead bridge must not leave a
live console painting a session that no longer exists. On the normal path the
wrapper does not kill the viewer; it waits, and the viewer dies on its own a
moment later when cv4pve-vdi disposes the bridge, which is the designed
teardown.

Two more behaviors worth knowing: the wrapper deletes whatever file path it is
given before validating it (cv4pve-vdi hands it a temp file it just wrote; do
not point the script at a file you want to keep), and a viewer that dies of a
signal exits the wrapper with 128+N rather than the viewer's raw negative
status.

The wrapper also passes `-ReconnectOnError=0`, so the viewer never offers a
reconnect of its own. That applies to the cv4pve-vdi path as well as to
`pve_console.py`: the viewer re-dials the address it was given, which is the
local bridge, and by the time a prompt appears that bridge has been disposed.
Under cv4pve-vdi the option costs nothing that worked reliably; under
`pve_console.py` it would compete with the launcher's own reconnect (see
[Reconnect](#reconnect)).

## If the picture freezes

A frozen frame means the session is dead, not busy. TigerVNC connects with
exclusive access unless told otherwise, and QEMU (PVE's default
`share=allow-exclusive`) honors that by disconnecting every other viewer: a
new console window ends any live session for the same VM, and the window left
on screen is the dead one. The wrapper passes `-Shared` on every launch, so
its connections disconnect nobody. A client that connects outside the wrapper
and asks for exclusive access can still end a session; `qm monitor <vmid>` →
`info vnc` on the host shows who is connected.

Two host-side lifetimes are worth knowing. The console ticket's roughly
40-second window constrains opening a connection, not a session already
running. An open session ends when the proxy task hits its idle timeout,
about 15 minutes with no traffic in either direction, or when an exclusive
client connects. cv4pve-vdi 1.8.0 ships `Corsinvest.ProxmoxVE.Api.Extension`
9.2.4, whose bridge can leave the local socket open when the session ends, so
TigerVNC keeps the last framebuffer and your input goes nowhere. That is fixed
in the library's 9.2.6, which closes both sides together and logs which
direction stopped. Until the app ships a release that carries it, close the
window and open the console again. `pve_console.py` is not affected: it bridges
the websocket itself and closes both sides together, and it reconnects (see
[Reconnect](#reconnect)).

## Reconnect

PVE ends a console session for reasons that have nothing to do with you: the
proxy task's idle timeout (about 15 minutes with no traffic either way), a
backup or snapshot pausing the guest agent, an exclusive client connecting from
elsewhere, or the bridge being disposed when its websocket is torn down. When
that happens, `pve_console.py` notices that the websocket closed while the
viewer was still connected, and starts a fresh session: a new `pvesh vncproxy`
mint, a new websocket, a new local listener, a new viewer window.

It retries five times, two seconds apart, then gives up with status 1, whether
the sessions kept dropping or the reconnect attempts never got a console open at
all. A run that exhausted its retries did not end because anyone closed the
window, so it does not report the viewer's status, and the line it prints on the
way out says whether sessions kept dropping or reconnects never opened one.

That budget counts consecutive failures rather than lifetime ones. A session
that held a working console for a minute or more earns a fresh allowance,
because otherwise a console you left open would spend the whole budget on PVE's
routine idle timeouts and then refuse to reconnect the first time it genuinely
needed to. The minute is measured from the moment the viewer's connection is
accepted, not from the moment the launcher starts minting a ticket, so a slow
pveproxy cannot refill the budget by being slow. A VM that is really gone fails
at the mint in well under a second, so its attempts never reset and the loop
still stops. An earned allowance is applied before the budget is read as spent,
so a reconnect that came back and worked for a minute gets another try instead
of being counted as one failure too many.

A console that keeps working therefore never gives up, which is the point: the
budget ends a run of quick failures, not a long afternoon. A host that drops the
session every minute reconnects every minute for as long as it keeps doing so,
one mint per minute.

A connection that dies without closing is found by TCP keepalive. The launcher
arms keepalive on the websocket with a 30-second idle time, a 10-second probe
interval, and three unanswered probes, so an idle peer that has silently gone
away (a host rebooted behind a VPN, a laptop that slept, a path that dropped
state) is detected in about a minute and the reconnect starts. The probes are
answered by the peer's kernel without the console sending anything, so an idle
desktop is unaffected. A connection that dies with data still unacknowledged is
found when the kernel stops retransmitting instead, which on Linux defaults to
about fifteen minutes; the one-minute bound covers the idle case. A path that
drops the probes looks the same as a dead peer, so that console reconnects
rather than freezing; the probes are ordinary in-flow segments, which a
stateful firewall passes. A read deadline could not do this job, because VNC
sends nothing while the desktop is idle and a timeout could not tell a quiet
session from a dead one.

A reconnect that fails outright (an ssh blip, a pveproxy that has not settled)
costs an attempt and is retried. The very first attempt is never retried, so a
switched-off VM or a mistyped `--vmid` answers the ordinary one-line `error:`
path and exits 2. `--no-reconnect` keeps the older contract and reports the
viewer's own status.

The launcher owns retries rather than TigerVNC because the viewer's own
reconnect re-dials the address it was given, which is the launcher's local
listener, and that bridge is gone by the time the prompt appears. The wrapper
therefore passes `-ReconnectOnError=0`, so the viewer exits when the session
ends instead of offering a reconnect that cannot succeed.

Every recorded drop stops the viewer process, but only a drop before the VNC
handshake finishes needs it. On an ordinary drop the viewer has already exited
by the time the launcher looks, so the stop is a no-op. Before the handshake,
TigerVNC reports the closed bridge as a fatal error and raises an alert dialog
instead of exiting, and the launcher would wait on that dialog instead of
starting the next session. A reconnect that depends on someone noticing a dialog
is not a reconnect. The viewer still logs the error before it goes.

Closing the window yourself is not retried. The launcher tells the two apart by
which side of the bridge stopped first: if the viewer's TCP connection ends
before the websocket does, you dismissed the console and nothing is reopened.
`SIGTERM`, `SIGINT`, and `SIGHUP` also stop the loop, so an interrupt is never
answered with a new window.

The local listener is not authenticated. It binds loopback only, so the peer is
on this machine, and the console is still gated by PVE's one-time VNC ticket,
which lives in a 0600 file inside a 0700 directory. A process owned by another
user on a shared machine can still win the accept race in the moment between the
listener opening and the viewer's dial-in, which leaves the real viewer
unaccepted and the console unopened. Neither platform reports a TCP peer's
credentials directly, and Linux's `SO_PEERCRED` works only for UNIX-domain
sockets, so the launcher cannot tell the viewer from another local process. The
window is short, the console content is not at risk, and the denial is only
possible on a machine with other users.

## Errors

Every rejection prints one line starting with `error:` and exits 2, before
anything is launched; a bad invocation (no argument, or `-h`) prints a `usage:`
line instead. Diagnostics name the failed check, not the bytes that failed
it. Two deliberate exceptions, both bounded: the charset failure reports the
Unicode code points of rejected characters (never the characters), and the
unknown-key message echoes key names only when they look like something
cv4pve-vdi would write. The three ticket messages tell you which stage broke:

| Message | Meaning |
| --- | --- |
| `missing key(s) in connection file: ...` | cv4pve-vdi wrote a file without one of the required keys. It names the keys that are **absent**. |
| `password= is empty: cv4pve-vdi got no VNC ticket from PVE` | PVE refused the ticket. Check that the user holds VM.Console and VM.Audit on the guest, and that the guest is running. |
| `password (VNC ticket) has N unexpected character(s): U+XXXX` | Something other than PVE wrote this file, or the ticket was mangled. Reports the offending code points. |

The rest fail closed on the file itself: unknown or duplicate keys, a second
section, a `[DEFAULT]` section, `type` other than `vnc`, `host` other than
`127.0.0.1`, a port outside 1-65535, a `title` that is not 1-200 printable
ASCII characters, a `delete-this-file` value other than `1`, a file that is
not valid UTF-8 or not valid INI, and a `.vv` over 4096 bytes.

## Why it checks so much of the file

The `.vv` is written from a Proxmox API response, and this script feeds it to a
viewer. So:

- The viewer starts from a list argv. No shell, no `eval`, no `shell=True`, so
  nothing in the file can become command syntax. Printable ASCII `!` through
  `~` is allowed in the ticket on purpose, including characters a shell would
  read. The ticket reaches one place, the 0600 password file, and `configparser`
  with `interpolation=None` round-trips every one of them unchanged.
- The ticket never enters argv, the environment, or any log. The password file
  holds the 8 obfuscated bytes and nothing else. Diagnostics name the failed
  check rather than the bytes that failed it, with two bounded exceptions: the
  charset failure reports code points only, and whitelist-shaped unknown key
  names are echoed.
- `VNC_PASSWORD` and `VNC_USERNAME` are stripped from the child environment.
  TigerVNC prefers those over `-passwd`, so a stale value would silently beat
  the ticket.
- Every check runs before the viewer launches. A file that fails anything gets
  deleted and nothing starts.

## Tests

```sh
python3 -m unittest test_cv4pve_tigervnc_wrapper
```

48 tests, no network, and TigerVNC is never started: `main()` is driven
end to end against `/bin/sh` stubs. One stub records the password file's bytes
and mode, proving the file holds exactly `vncpasswd_obfuscate(ticket)` and
nothing else; another exits 7 to prove the child's exit code passes through;
another kills itself to prove a signaled viewer exits 128+N; and two run the
real script as a subprocess to prove SIGTERM and SIGINT each clean up the
password file on their way out. `find_viewer` always runs for real, pointed at
a stub through `$CV4PVE_TIGERVNC_VIEWER`.

The DES port is checked against the vector documented in TigerVNC's `d3des.c`
(`c95744256a5ed31d`) and cross-checked against `openssl enc -des-ecb`, which the
test skips if this machine's OpenSSL has no DES. TigerVNC's DES consumes each key
byte least-significant-bit-first and ignores the high bit, so a textbook-DES
oracle disagrees with it. The equivalence
`des_vnc(block, key) == std_des(block, bitrev_each_byte(key))` is asserted both
ways.

## Provenance

The DES tables and round function are transcribed from TigerVNC's
`common/rfb/d3des.c`. That file's own header reads, in part:

> This is D3DES (V5.09) by Richard Outerbridge with the double and
> triple-length support removed for use in VNC. Also the bytebit[] array
> has been reversed so that the most significant bit in each byte of the
> key is ignored, not the least significant.
>
> These changes are: Copyright (C) 1999 AT&T Laboratories Cambridge.
> All Rights Reserved.
>
> A portable, public domain, version of the Data Encryption Standard.
> Copyright (c) 1988,1989,1990,1991,1992 by Richard Outerbridge.

Outerbridge's implementation is public domain by its own statement. The AT&T
Cambridge reduction is not covered by that grant: it carries its own copyright
line and "All Rights Reserved", with a warranty disclaimer and no copyleft
terms. The encryption half is transcribed unchanged from the file the VNC
ecosystem has distributed since 1999; the decryption half is omitted as
unneeded. That code sits alongside this repo's MIT license on everything else.
TigerVNC itself is GPLv2; outside `d3des.c`, the only thing taken from it is
the fixed 8-byte obfuscation key its `common/rfb/obfuscate.cxx` defines, and
the viewer is a separate process this script only execs.

Everything else was written for this repo. `.vv` field names and the ticket
format come from reading `Corsinvest/cv4pve-api-dotnet`
`RemoteViewerHelper.CreateVncWebSocketBridgeAsync` and `PVE::API2::Nodes.pm` at
the versions named above.

`icon.svg` is the cv4pve-vdi icon from that project's repository
(`docs/public/icon.svg`). Its pictogram is Lucide's "screen-share", used under
the ISC license.
