#!/usr/bin/env python3
"""Open a PVE console in TigerVNC without cv4pve-vdi.

Why this exists: cv4pve-vdi's VncWebSocketBridge stops relaying viewer input
while the screen keeps updating, so its consoles render but accept no mouse
or keyboard. This launcher bridges the same websocket itself, stdlib only,
and launches cv4pve_tigervnc_wrapper for the viewer.

    ./pve_console.py --host pve.lan --node pve --vmid 101

Ticket minting uses SSH to the PVE host as root (an authorized key is
required); the websocket then carries the session cookie and the one-time
VNC ticket exactly as the PVE web console does.

  1. mint a websocket VNC ticket over SSH (pvesh vncproxy),
  2. connect the websocket to pveproxy's vncwebsocket endpoint,
  3. listen on a local port, write the .vv, and run the wrapper,
  4. relay bytes both ways until the viewer exits, then clean up,
  5. if PVE ended the session rather than the user closing the window, mint a
     fresh ticket and start again (--no-reconnect turns this off).

Security properties inherited from the wrapper: the ticket never enters
argv, env, or logs; the .vv is deleted as soon as the wrapper reads it;
the local listener binds loopback only and accepts a single connection.
"""

import argparse
import base64
import errno
import hashlib
import json
import re
import shlex
import os
import signal
import socket
import ssl
import struct
import subprocess
import sys
import contextlib
import tempfile
import threading
import time
import urllib.parse

# RFC 6455: control frame payloads are capped at 125 bytes. Both the pong
# producer and the parser enforce it so the echo path cannot become a
# protocol violator.
_WS_CONTROL_MAX = 125
# One frame is capped at 16 MiB; a fragmented message has no frame-level
# bound, so reassembly is capped separately at _WS_MAX_MESSAGE_BYTES.
_WS_FRAME_MAX_BYTES = 16 * 1024 * 1024
_WS_OP_CONT, _WS_OP_TEXT, _WS_OP_BINARY = 0x0, 0x1, 0x2
_WS_OP_CLOSE, _WS_OP_PING, _WS_OP_PONG = 0x8, 0x9, 0xA


# --------------------------------------------------------------------------
# websocket framing (RFC 6455, client side)
# --------------------------------------------------------------------------


def _disable_nagle(sock):
    # Interactive traffic (viewer input events) must not sit in Nagle's
    # buffer waiting for an ACK; framebuffer bulk is unaffected.
    sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)


# A console that is idle sends no VNC traffic in either direction, so a read
# deadline cannot tell a quiet session from a dead one. TCP keepalive can: the
# probes are answered by the peer's kernel without the console sending
# anything, so an idle but healthy session is untouched, while a peer that has
# silently gone away makes the next read fail and the reconnect loop starts.
# The platform default idle time is two hours, which would leave the viewer
# frozen far longer than anyone would wait.
_KEEPALIVE_IDLE_S = 30
_KEEPALIVE_INTERVAL_S = 10
_KEEPALIVE_COUNT = 3


def _enable_keepalive(sock):
    """Tune TCP keepalive so a half-open console connection is found quickly.

    Best effort by design: a platform that exposes only some of these knobs
    still gets the rest, and an option the kernel refuses is not a reason to
    fail a console that would otherwise work. The idle knob is named
    differently on macOS/BSD and Linux, and CPython 3.9 does not export
    Darwin's at all, so that one is spelled out by its value there.
    """
    idle = getattr(socket, "TCP_KEEPIDLE", None)        # Linux
    if idle is None:
        idle = getattr(socket, "TCP_KEEPALIVE", None)   # BSD, when exported
    if idle is None and sys.platform == "darwin":
        idle = 0x10                                     # Darwin TCP_KEEPALIVE
    with contextlib.suppress(OSError):
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1)
    for opt, value in ((idle, _KEEPALIVE_IDLE_S),
                       (getattr(socket, "TCP_KEEPINTVL", None),
                        _KEEPALIVE_INTERVAL_S),
                       (getattr(socket, "TCP_KEEPCNT", None),
                        _KEEPALIVE_COUNT)):
        if opt is None:
            continue
        with contextlib.suppress(OSError):
            sock.setsockopt(socket.IPPROTO_TCP, opt, value)


def ws_send_frame(sock, payload, opcode=_WS_OP_BINARY):
    """Send one client frame; client frames are always masked."""
    mask = os.urandom(4)
    n = len(payload)
    if n <= _WS_CONTROL_MAX:
        header = bytes([0x80 | opcode, 0x80 | n])
    elif n <= 0xFFFF:
        header = bytes([0x80 | opcode, 0x80 | 126]) + struct.pack(">H", n)
    else:
        header = bytes([0x80 | opcode, 0x80 | 127]) + struct.pack(">Q", n)
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(header + mask + masked)


class WsReader:
    """Parses unmasked server frames from a socket."""

    def __init__(self, sock, initial=b""):
        self.sock = sock
        # bytearray: += extends in place; immutable bytes re-copied the whole
        # accumulated buffer per ~16 KiB TLS record (quadratic per frame).
        self.buf = bytearray(initial)

    def _need(self, n):
        while len(self.buf) < n:
            chunk = self.sock.recv(65536)
            if not chunk:
                raise EOFError("websocket closed by server")
            self.buf += chunk

    def frame(self):
        """Return (fin, opcode, payload) for the next frame."""
        self._need(2)
        b1, b2 = self.buf[0], self.buf[1]
        if b1 & 0x70:
            raise ValueError("websocket RSV bits set (no extension negotiated)")
        if b2 & 0x80:
            raise ValueError("server frames must not be masked")
        opcode = b1 & 0x0F
        if opcode not in (_WS_OP_CONT, _WS_OP_TEXT, _WS_OP_BINARY,
                          _WS_OP_CLOSE, _WS_OP_PING, _WS_OP_PONG):
            raise ValueError(f"unexpected websocket opcode {opcode}")
        if opcode >= 8 and not (b1 & 0x80):
            raise ValueError(f"fragmented control frame (opcode {opcode})")
        fin = bool(b1 & 0x80)
        n, off = b2 & 0x7F, 2
        if n == 126:
            self._need(4)
            n = struct.unpack(">H", self.buf[2:4])[0]
            off = 4
        elif n == 127:
            self._need(10)
            n = struct.unpack(">Q", self.buf[2:10])[0]
            off = 10
        if n > _WS_FRAME_MAX_BYTES:
            raise ValueError(f"oversized websocket frame: {n}")
        if opcode >= 8 and n > _WS_CONTROL_MAX:
            raise ValueError(f"control frame payload {n} exceeds {_WS_CONTROL_MAX} bytes")
        self._need(off + n)
        payload = bytes(self.buf[off:off + n])
        del self.buf[:off + n]  # drop the consumed prefix without re-copying it
        return fin, opcode, payload


# --------------------------------------------------------------------------
# PVE side: ticket mint over SSH, then the websocket upgrade
# --------------------------------------------------------------------------

_WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"

# A fragmented message has no frame-level bound (frames stop at
# _WS_FRAME_MAX_BYTES); this caps reassembly so a hostile server cannot grow
# the buffer without limit.
_WS_MAX_MESSAGE_BYTES = 64 * 1024 * 1024



def expected_ws_accept(key):
    """The Sec-WebSocket-Accept value a server must return for our key."""
    return base64.b64encode(hashlib.sha1((key + _WS_GUID).encode()).digest()).decode()


def mint(host, node, vmid):
    """Mint a websocket VNC ticket plus an API session cookie over SSH."""
    try:
        out = subprocess.check_output(
            ["ssh", "-o", "BatchMode=yes", "-o", "ConnectTimeout=8", "root@" + host,
             f"pvesh create /nodes/{shlex.quote(node)}/qemu/{vmid}/vncproxy"
             " --websocket 1 --output-format json; "
             "perl -MPVE::AccessControl -e 'print PVE::AccessControl::assemble_ticket(q(root@pam))'"],
            timeout=30,
        ).decode()
    except subprocess.CalledProcessError:
        # ssh's own diagnostic (unreachable, auth refused) is already on our
        # stderr; add the one-line contract error, not a traceback.
        raise RuntimeError(f"could not reach {host} over ssh to mint the ticket") from None
    except subprocess.TimeoutExpired:
        raise RuntimeError(f"ssh to {host} timed out minting the ticket") from None
    except UnicodeDecodeError:
        # Root banners or locale noise can carry non-UTF-8 bytes; the JSON and
        # ticket line are ASCII, so anything undecodable is junk around them.
        raise RuntimeError(f"ssh to {host} produced non-UTF-8 output") from None
    idx = out.find("\nPVE:")
    if idx < 0:
        # pvesh's JSON body contains the one-time ticket; echo nothing from it.
        raise RuntimeError(f"could not mint ticket on {host}: pvesh produced no ticket line")
    try:
        vnc = json.loads(out[:idx])
    except ValueError:
        # The ticket line without valid JSON means pvesh changed or broke; the
        # body may hold the ticket, so echo nothing.
        raise RuntimeError(f"pvesh on {host} returned a non-JSON ticket response") from None
    if not isinstance(vnc, dict):
        raise RuntimeError(f"pvesh on {host} returned unexpected JSON")
    missing = [k for k in ("port", "ticket") if not vnc.get(k)]
    if missing:
        raise RuntimeError(f"pvesh response is missing {', '.join(missing)}")
    api_ticket = out[idx + 1:].strip()
    # The cookie becomes a request header; non-printable remote output must
    # not reach it (an embedded newline would smuggle request lines).
    if not re.fullmatch(r"[\x21-\x7e]+", api_ticket):
        raise RuntimeError(f"ssh to {host} produced an unusable ticket cookie")
    return vnc, api_ticket


def ws_connect(host, port, node, vmid, vnc, api_ticket, validate_cert):
    raw = socket.create_connection((host, port), timeout=10)
    _disable_nagle(raw)
    _enable_keepalive(raw)
    ctx = ssl.create_default_context()
    if validate_cert:
        ctx.verify_mode = ssl.CERT_REQUIRED
        ctx.check_hostname = True
    else:
        # The root session cookie rides this connection; an unvalidated
        # certificate means a man in the middle could read it. Only reached
        # with explicit --insecure, because self-signed hosts are the norm
        # for PVE.
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
        print("warning: certificate validation off; the root session cookie "
              "is sent unvalidated (--insecure)", file=sys.stderr)
    try:
        sock = ctx.wrap_socket(raw, server_hostname=host)
    except ssl.SSLCertVerificationError:
        raise RuntimeError(
            f"TLS certificate validation failed for {host}; pass --insecure "
            "if the host uses a self-signed certificate") from None
    except ssl.SSLError as exc:
        # A non-certificate handshake failure (downgrade, cipher mismatch, a
        # plain-HTTP port) must not coach the user into disabling validation;
        # an active MITM could be the cause.
        raise RuntimeError(
            f"TLS handshake with {host} failed: {_printable(str(exc))}") from None
    key = base64.b64encode(os.urandom(16)).decode()
    q = urllib.parse.urlencode({"port": vnc["port"], "vncticket": vnc["ticket"]})
    request = (
        f"GET /api2/json/nodes/{node}/qemu/{vmid}/vncwebsocket?{q} HTTP/1.1\r\n"
        f"Host: {host}:{port}\r\n"
        "Upgrade: websocket\r\n"
        "Connection: Upgrade\r\n"
        f"Sec-WebSocket-Key: {key}\r\n"
        "Sec-WebSocket-Version: 13\r\n"
        "Sec-WebSocket-Protocol: binary\r\n"
        f"Cookie: PVEAuthCookie={api_ticket}\r\n"
        "\r\n"
    )
    sock.sendall(request.encode())
    sock.settimeout(10)  # a stalled upgrade must not hang the launcher
    buf = b""
    while b"\r\n\r\n" not in buf:
        if len(buf) > 65536:
            raise RuntimeError("websocket upgrade response too large")
        chunk = sock.recv(4096)
        if not chunk:
            raise RuntimeError("EOF during websocket upgrade")
        buf += chunk
    sock.settimeout(None)  # only a confirmed session may block indefinitely
    head, _, rest = buf.partition(b"\r\n\r\n")
    status_line = head.split(b"\r\n")[0].decode("latin-1")
    parts = status_line.split(" ", 2)
    code = parts[1] if len(parts) > 1 else ""
    if code != "101":
        # Parse the code by position: a server-controlled reason phrase may
        # contain " 101 " anywhere.
        raise RuntimeError(f"websocket upgrade refused: {_printable(status_line)}")
    accept = None
    for line in head.split(b"\r\n")[1:]:
        name, _, value = line.partition(b":")
        if name.strip().lower() == b"sec-websocket-accept":
            accept = value.strip().decode("latin-1")
    if accept != expected_ws_accept(key):
        raise RuntimeError("websocket accept key mismatch")
    return sock, rest


# --------------------------------------------------------------------------
# local bridge and viewer launch
# --------------------------------------------------------------------------


# A dropped console is normal in PVE's life (a backup snapshot pauses the
# agent, a host task restarts the bridge, the ticket's websocket times out),
# so the launcher re-mints a ticket and re-bridges rather than leaving a dead
# window. The bound keeps a genuinely gone VM from turning the launcher into a
# mint-ssh loop.
_RECONNECT_MAX = 5
_RECONNECT_DELAY_S = 2.0
# A session that ran at least this long was a working console, so the next
# drop starts a fresh budget rather than drawing down a lifetime one. PVE's
# idle timeout is roughly fifteen minutes, which ordinary use hits routinely.
# The floor is what keeps the bound meaningful: a VM that is really gone fails
# at the mint in well under a second, so its attempts never reset and the loop
# still stops. Worst case for a long-lived session that keeps dropping is one
# mint per minute, which is not a loop worth stopping.
_RECONNECT_RESET_S = 60.0


class _DropSignal(threading.Event):
    """An Event that remembers the instant it was first set.

    A dropped session's measured length has to stop when the drop was observed,
    not when the viewer finally exits: the viewer is stopped after a drop, and a
    slow exit there would count as console time and could push a session just
    under the reset floor over it.
    """

    def __init__(self):
        super().__init__()
        self.at = None

    def set(self):
        if self.at is None:
            self.at = time.monotonic()
        super().set()


def bridge_and_launch(vnc, api_ticket, args):
    """Bridge one PVE websocket to a local VNC listener and run the viewer.

    Returns (viewer_exit_code, ended_by_server, seconds). ended_by_server is
    True when the PVE side closed the websocket before the viewer exited, which
    is the signal the caller needs to tell a dropped session from a closed
    window. seconds is how long the established bridge carried the console,
    measured from the moment the viewer's connection was accepted and both
    pumps started. Ticket minting, the websocket handshake, and the wait for
    the viewer to dial in are setup, not session time, and are deliberately
    outside that measurement: a caller deciding whether this was a working
    console must not be able to reach its threshold by being slow. Reaching
    the return at all means the bridge was established; every earlier failure
    raises instead.
    """
    sock, pending = ws_connect(args.host, args.port, args.node, args.vmid,
                               vnc, api_ticket, args.validate_cert)
    reader = WsReader(sock, pending)
    # Set before the server-side pump ends its read loop for a reason that was
    # not our doing; see ws_to_tcp.
    server_closed = _DropSignal()
    # Set when the viewer's side of the bridge goes away first, because the
    # CLOSE frame we then send makes the server say goodbye too, and that
    # goodbye must not be mistaken for a drop the launcher should retry.
    viewer_gone = threading.Event()

    # Everything allocated below is released by the single finally at the end,
    # which is why each handle starts as None: a signal or an OSError landing
    # between the websocket connecting and the viewer launching would otherwise
    # leak the listener and the .vv file, which holds the session ticket in
    # plaintext. A reconnecting run walks this window once per attempt.
    listener = None
    vv_dir = None
    vv_path = None
    viewer = None
    tcp = None
    try:
        listener = socket.socket()
        listener.bind(("127.0.0.1", 0))
        listener.listen(1)
        local_port = listener.getsockname()[1]

        vv_dir = tempfile.mkdtemp(prefix="pve-console-")
        vv_path = os.path.join(vv_dir, "console.vv")
        with open(vv_path, "w") as fh:
            fh.write("[virt-viewer]\ntype=vnc\nhost=127.0.0.1\n"
                     f"port={local_port}\npassword={vnc['ticket']}\n"
                     f"title=VNC: VM {args.vmid}\ndelete-this-file=1\n")

        wrapper = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                               "cv4pve_tigervnc_wrapper.py")
        env = dict(os.environ)
        if args.viewer:
            env["CV4PVE_TIGERVNC_VIEWER"] = args.viewer
        viewer = subprocess.Popen([sys.executable, wrapper, vv_path], env=env)
        # A viewer that exits without connecting must not hang the launcher:
        # poll it while waiting for the bridge connection. A connection that
        # aborts before accept (ECONNABORTED) is transient; keep waiting.
        listener.settimeout(1)
        while tcp is None:
            try:
                tcp, _ = listener.accept()
                continue  # connected: skip the liveness check below
            except socket.timeout:
                pass
            except OSError as exc:
                if exc.errno != errno.ECONNABORTED:
                    raise
                # A sustained abort flood must not spin the loop: back off.
                time.sleep(0.1)
            if viewer.poll() is not None:
                raise RuntimeError(
                    "viewer exited without connecting to the console bridge"
                ) from None
        listener.settimeout(None)
        _disable_nagle(tcp)
        tcp.settimeout(None)
        # The console exists from this instant: the viewer's connection is
        # accepted and the bridge is carrying it. Everything before this line
        # is setup whose duration says nothing about whether the console
        # worked, so the session's own clock starts here.
        established = time.monotonic()
        print(f"console: VM {args.vmid} on 127.0.0.1:{local_port}", file=sys.stderr)

        def ws_to_tcp():
            # Reassembly state: frag_op is None whenever no fragmented
            # message is in progress. The buffer alone cannot be the sentinel
            # because a legal first fragment may be empty.
            #
            # server_closed distinguishes why this pump stopped: its read side
            # ending (a CLOSE frame, or the websocket reaching EOF) means PVE
            # dropped the session and the console is worth re-minting.
            #
            # A viewer-initiated close also produces a goodbye from the server
            # (the CLOSE frame tcp_to_ws sends, or the socket closing after it),
            # so the read side cannot tell the two cases apart on its own, and
            # it cannot rely on a race either. What makes it safe is causality:
            # the only thing that can deliver a server goodbye before this pump
            # has seen the viewer go is a message that is a *response* to
            # something we sent, and we only send the goodbye-provoking CLOSE
            # frame after viewer_gone is already set. A viewer FIN and a PVE
            # goodbye are not on the same wire, so they cannot arrive in the
            # other order by luck. The guards below therefore suppress the
            # goodbye in exactly the case it was caused by, and nothing else.
            try:
                frag_op = None
                frag = bytearray()
                while True:
                    try:
                        fin, opcode, payload = reader.frame()
                    except (EOFError, OSError):
                        if not viewer_gone.is_set():
                            server_closed.set()
                        raise
                    if opcode == _WS_OP_CLOSE:
                        if not viewer_gone.is_set():
                            server_closed.set()
                        break
                    if opcode == _WS_OP_PING:
                        try:
                            ws_send(payload, _WS_OP_PONG)
                        except (EOFError, OSError):
                            # The write side of this pump is the socket to PVE,
                            # so a failed PONG is PVE's end going away while the
                            # viewer was still there. Left unrecorded it falls
                            # into the handler below, which sets no flag, and the
                            # launcher reads that as "the user closed the window"
                            # and leaves a dead console on screen.
                            if not viewer_gone.is_set():
                                server_closed.set()
                            raise
                        continue
                    if opcode == _WS_OP_PONG:
                        continue
                    if opcode in (_WS_OP_TEXT, _WS_OP_BINARY):
                        if frag_op is not None:
                            # RFC 6455 5.4: only control frames may interleave
                            # with a fragmented message; accepting a complete
                            # data frame here would reorder server bytes.
                            raise ValueError(
                                "data frame during message reassembly")
                        if not fin:
                            frag_op, frag = opcode, bytearray(payload)
                            continue
                    elif opcode == _WS_OP_CONT:
                        if frag_op is None:
                            raise ValueError(
                                "continuation frame without a started message")
                        frag += payload
                        if len(frag) > _WS_MAX_MESSAGE_BYTES:
                            raise ValueError(
                                "fragmented message exceeds "
                                f"{_WS_MAX_MESSAGE_BYTES} bytes")
                        if not fin:
                            continue
                        payload, opcode = bytes(frag), frag_op
                        frag_op, frag = None, bytearray()
                    if payload:
                        tcp.sendall(payload)
            except ValueError as exc:
                # A protocol violation must be diagnosable, not silent: the
                # viewer just sees a dead socket otherwise.
                print(f"console: protocol error, ending session: {exc}",
                      file=sys.stderr)
                # Recorded as a drop rather than left to look like a closed
                # window. Whatever the server sent put our view of the frame
                # stream out of step, so this bridge cannot carry the console
                # any further, and the user certainly did not ask for it to
                # stop. Reporting no reason at all would leave a dead window on
                # screen with no reconnect, which is the outcome the whole
                # discrimination exists to avoid.
                if not viewer_gone.is_set():
                    server_closed.set()
            except (EOFError, OSError):
                pass
            finally:
                # A viewer stuck in a modal fatal-error alert holds the main
                # thread in viewer.wait() until someone dismisses a dialog
                # about a session they never saw, which stops the next session
                # from ever being minted. That happens when the bridge dies
                # before the RFB handshake completes: the viewer takes the EOF
                # as a fatal error and alerts rather than exiting. Terminating
                # the wrapper releases the wait, and its own signal handler
                # stops the viewer and removes the password file.
                #
                # Two conditions, each earning its place:
                #   - a recorded drop, because an unrecorded pump exit is not a
                #     case the launcher reconnects on, and a viewer the user
                #     closed has to be left alone;
                #   - reconnect enabled, because this exists to keep a loop
                #     going. With --no-reconnect the launcher returns straight
                #     after this wait and reports the viewer's own status, and
                #     a signal sent here would replace that status on the
                #     ordinary drop path, where the viewer exits by itself a
                #     moment later.
                #
                # A viewer that already exited needs no check of its own:
                # Popen.terminate polls first and signals nothing once the
                # process is gone, which is what keeps the ordinary drop's
                # status reportable.
                if server_closed.is_set() and args.reconnect:
                    with contextlib.suppress(OSError):
                        viewer.terminate()
                # The session is over from the server side; make sure the
                # viewer sees it too instead of freezing on its last
                # framebuffer.
                with contextlib.suppress(OSError):
                    tcp.shutdown(socket.SHUT_RDWR)
                tcp.close()

        def tcp_to_ws():
            # Why this pump stops is part of the drop-vs-close decision, so the
            # exits are recorded separately rather than all as "the viewer left".
            writing = False
            try:
                while True:
                    data = tcp.recv(65536)
                    if not data:
                        # The viewer closed its end: the user dismissed it.
                        break
                    writing = True
                    ws_send(data)
                    writing = False
            except OSError:
                if writing:
                    # The write side of this pump is the websocket, so a failed
                    # write means PVE's end went away while the viewer was still
                    # sending. That is a drop, not a closed window; recording it
                    # as viewer_gone here would suppress server_closed and leave
                    # a dead console on screen with no reconnect.
                    server_closed.set()
            finally:
                # Record this before sending the CLOSE frame, so the goodbye
                # that frame provokes is not read as PVE dropping the session.
                # Set even when server_closed already is: the only readers of
                # this flag suppress a set of server_closed, which is a no-op
                # there, and one unconditional store is less to reason about
                # than a guard no test can distinguish.
                viewer_gone.set()
                with contextlib.suppress(OSError):
                    ws_send(b"", _WS_OP_CLOSE)

        ws_lock = threading.Lock()

        def ws_send(data, opcode=_WS_OP_BINARY):
            with ws_lock:
                ws_send_frame(sock, data, opcode)

        pumps = [threading.Thread(target=ws_to_tcp, daemon=True),
                 threading.Thread(target=tcp_to_ws, daemon=True)]
        for t in pumps:
            t.start()
        code = viewer.wait()
        # Captured before teardown closes the websocket: closing it makes the
        # pump's read side raise, which would otherwise look like the server
        # hanging up on a session the user closed themselves. A server-side
        # drop always sets the event before it can reach the viewer, so
        # reading it here cannot miss one.
        if code < 0:
            # The process waited on is the wrapper, and a wrapper killed by a
            # signal reports -N. Report the conventional 128+N instead: this
            # value reaches sys.exit on the paths that hand a viewer's status
            # back to the caller, and a negative one there is masked to a
            # meaningless byte. Same convention the wrapper applies to the
            # viewer it waits on.
            code = 128 - code
        # A dropped session ends at the instant the drop was observed, not when
        # the viewer finishes exiting after being stopped: that delay is
        # teardown, and counting it would let a session just under the reset
        # floor earn a reset on the strength of how long TigerVNC took to die.
        ended_at = (server_closed.at if server_closed.at is not None
                    else time.monotonic())
        return code, server_closed.is_set(), ended_at - established
    except BaseException:
        # The viewer may already be running; any failure between launch and
        # steady state must not orphan it with the bridge still live. The None
        # check keeps a failed Popen from being replaced by an AttributeError.
        if viewer is not None:
            with contextlib.suppress(OSError):
                viewer.terminate()
        raise
    finally:
        # Teardown on every path: close the local socket first so the viewer
        # cannot be left painting a dead session, then the websocket.
        # shutdown before close so a pump parked in recv is reliably woken.
        # Signals are ignored only for the duration of this tail, so a repeat
        # TERM/Ctrl-C cannot abort the cleanup (the .vv unlink) once this store
        # lands. Clearing it again on the way out is what makes that window
        # per-session: a reconnecting launcher that left it set would ignore
        # every signal for the rest of its life, leaving no way to stop it
        # except an uncatchable SIGKILL.
        _SHUTDOWN_STATE["tearing_down"] = True
        try:
            if tcp is not None:
                with contextlib.suppress(OSError):
                    tcp.shutdown(socket.SHUT_RDWR)
            if listener is not None:
                with contextlib.suppress(OSError):
                    listener.close()
            with contextlib.suppress(OSError):
                sock.shutdown(socket.SHUT_RDWR)
            with contextlib.suppress(OSError):
                sock.close()
            # Guarded rather than bare: unlink(None) raises TypeError, which
            # suppress(OSError) would not catch, and these stay None when the
            # failure happened before they were allocated.
            if vv_path is not None:
                with contextlib.suppress(OSError):
                    os.unlink(vv_path)
            if vv_dir is not None:
                with contextlib.suppress(OSError):
                    os.rmdir(vv_dir)
        finally:
            _SHUTDOWN_STATE["tearing_down"] = False


# tearing_down is armed only for the duration of one session's teardown tail
# and cleared again, so it marks a cleanup window rather than a session having
# ended. signalled is set by the signal handler on every path, including a
# signal that arrives inside that window and is deliberately not raised, which
# is what the reconnect decision consults.
_SHUTDOWN_STATE = {"tearing_down": False, "signalled": False, "signum": None}


def session_loop(args):
    """Run console sessions until the user closes the window or retries run out.

    PVE mints a fresh ticket and port for every vncproxy call, so a reconnect
    cannot reuse the first session's credentials: each attempt re-mints over
    ssh, re-bridges, and launches a fresh viewer. The viewer's own reconnect
    is turned off (see the wrapper) because it re-dials the previous session's
    local port, which is a bridge that has already been torn down.

    Only a server-side drop is retried. A viewer that exits with the websocket
    still open is the user closing the window, and re-launching a console they
    dismissed would be the wrong kind of helpful. --no-reconnect asks for zero
    retries, which is the same loop running once.
    """
    args.validate_cert = not args.insecure
    max_reconnects = _RECONNECT_MAX if args.reconnect else 0
    attempts = 0
    drops = 0
    failed = 0
    while True:
        failure = None
        established = None
        try:
            vnc, api_ticket = mint(args.host, args.node, args.vmid)
            code, ended_by_server, established = bridge_and_launch(
                vnc, api_ticket, args)
        except (RuntimeError, OSError) as exc:
            # A reconnect can fail at the mint or the bridge, usually because
            # the same hiccup that dropped the session has not settled yet.
            # That is the failure this loop exists to ride out, so it costs an
            # attempt instead of ending the run. The first attempt never
            # retries: a switched-off VM has to answer the plain one-line
            # error: contract immediately, exactly as it did before reconnects
            # existed, and a bad --vmid or --host must not be retried at all.
            # A spent budget is not re-raised here either: it is reported by
            # the give-up below, which is the status the README promises for
            # exhaustion and the one that distinguishes it from a setup failure
            # nobody ever got a console out of.
            if not attempts:
                raise
            # Flattened: this tool's failure contract is one line per error,
            # and a PVE task message can carry newlines.
            failure = " ".join(str(exc).split())
            failed += 1
            code, ended_by_server = 0, True
        if _SHUTDOWN_STATE["signalled"]:
            # A signal arrived; the user asked for this to end. Report the
            # conventional 128+N, the status the handler itself raises outside
            # the teardown window, rather than the viewer's own code: a signal
            # that lands inside that window used to come back as whatever the
            # viewer reported, so one Ctrl-C could exit 0, 130, or 143
            # depending on timing. Checked before the viewer-close return for
            # the same reason: a stop that arrives while the window is closing
            # is still a stop, and the same keystroke must not sometimes report
            # success.
            return 128 + _SHUTDOWN_STATE["signum"]
        if not ended_by_server:
            return code
        if failure is None:
            drops += 1
        # PVE ends an idle console on a timer of roughly fifteen minutes, so a
        # budget that counted every drop over the life of the process would be
        # spent on ordinary idle timeouts and then refuse to reconnect the
        # first time the session really needed it. Only a run of quick
        # failures is a loop worth stopping.
        #
        # Only a session that actually got established can prove the loop is
        # healthy, and only the time it spent established counts: a failed
        # reconnect never put a window on screen, and a slow mint or websocket
        # handshake on a session that then dropped is setup, not console time.
        # Counting either would let the budget refill itself on every attempt
        # and the loop would never stop.
        #
        # This runs before the exhaustion check below, not after it: a budget
        # that a working session has just earned is no longer spent, so the
        # fifth reconnect that came back for a minute and then dropped gets
        # another try rather than being read as the sixth failure in a row.
        if established is not None and established >= _RECONNECT_RESET_S:
            attempts = drops = failed = 0
        if attempts >= max_reconnects:
            if max_reconnects:
                # Report the two shapes separately rather than inferring one
                # from the last attempt's failure: a run can drop some sessions
                # and fail to open others, and the counts are what tell the
                # operator which is happening. They are zeroed with the budget,
                # so this describes the run of failures that stopped the loop.
                shapes = []
                if drops:
                    shapes.append(f"dropped the session {drops} "
                                  f"time{'' if drops == 1 else 's'}")
                if failed:
                    shapes.append(f"failed to reconnect {failed} "
                                  f"time{'' if failed == 1 else 's'}")
                sys.stderr.write(f"console: VM {args.vmid} "
                                 f"{' and '.join(shapes)}, giving up\n")
                # Not the viewer's code: a run that exhausted its retries did
                # not end because anyone closed the window, and callers of this
                # launcher read its status. --no-reconnect takes the branch
                # below instead and keeps reporting the viewer's code, which is
                # the contract it had before retries existed.
                return 1
            return code
        attempts += 1
        why = ("dropped the session, reconnecting" if failure is None
               else f"reconnect failed: {failure}; retrying")
        sys.stderr.write(f"console: VM {args.vmid} {why} "
                         f"({attempts}/{max_reconnects})\n")
        # A dropped bridge is usually a host task that will finish shortly; a
        # short pause beats a tight ssh loop when the VM is simply gone.
        time.sleep(_RECONNECT_DELAY_S)


def _on_signal(signum, _frame):
    # Recorded first, on every path: a stop request that arrives while the
    # teardown tail is running is not raised (that would abandon the .vv
    # unlink), but the reconnect decision has to honour it, or the launcher
    # answers a user's Ctrl-C by opening another console.
    _SHUTDOWN_STATE["signalled"] = True
    _SHUTDOWN_STATE["signum"] = signum
    if _SHUTDOWN_STATE["tearing_down"]:
        return
    # Raised after the flag is set: the reconnect decision needs to know a
    # stop was requested, and tearing_down cannot serve that purpose because
    # every session's own teardown finally arms it.
    raise SystemExit(128 + signum)


def _node_name(value):
    # PVE node names are DNS-label shaped; validating here keeps the value
    # safe for both the ssh command and the HTTP request line.
    if not re.fullmatch(r"[A-Za-z0-9][A-Za-z0-9.-]{0,62}", value):
        raise argparse.ArgumentTypeError(f"invalid node name: {value!r}")
    return value


def _printable(text, limit=120):
    # Server-controlled bytes must not reach stderr wearing terminal escapes
    # (they could spoof diagnostics or mask a MITM warning).
    return "".join(c if 0x20 <= ord(c) < 0x7F else "?" for c in text)[:limit]


def main(argv=None):
    ap = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    ap.add_argument("--host", required=True, help="PVE host address")
    ap.add_argument("--node", required=True, type=_node_name, help="cluster node name")
    ap.add_argument("--vmid", required=True, type=int, help="VM id")
    ap.add_argument("--port", type=int, default=8006, help="pveproxy port")
    ap.add_argument("--viewer", default=None,
                    help="viewer binary (default: the wrapper's TigerVNC path)")
    ap.add_argument("--insecure", action="store_true",
                    help="skip TLS certificate validation for self-signed PVE "
                         "hosts; the root session cookie then rides an "
                         "unvalidated connection")
    ap.add_argument("--no-reconnect", dest="reconnect",
                    action="store_false", default=True,
                    help="exit when PVE drops the session instead of "
                         "re-minting a ticket and reopening the console")
    args = ap.parse_args(argv)

    for sig in (signal.SIGTERM, signal.SIGINT, getattr(signal, "SIGHUP", None)):
        # SIGHUP (terminal close) kills by default disposition without running
        # any cleanup; it gets the same teardown path as TERM/INT.
        if sig is not None:
            signal.signal(sig, _on_signal)

    try:
        return session_loop(args)
    except (RuntimeError, OSError) as exc:
        # Minting, connection, and setup failures are one-line diagnostics,
        # not tracebacks.
        sys.stderr.write(f"error: {exc}\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
