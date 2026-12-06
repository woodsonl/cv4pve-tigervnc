#!/usr/bin/env python3
"""Tests for pve_console.py: frame codec round-trips, .vv emission, bridge
setup/pump behavior (reassembly, accept loop, protocol violations), ws_connect
TLS wiring, the mint error contract, and argument handling. No network, no
viewer, no PVE."""

import base64
import contextlib
import errno
import io
import os
import signal
import socket
import ssl
import struct
import shutil
import subprocess
import sys
import tempfile
import threading
import time
import unittest
from unittest import mock

import pve_console as pc


class FrameCodecTests(unittest.TestCase):
    """Client frames are masked with correct lengths; server frames parse."""

    def _server_frame(self, payload):
        n = len(payload)
        if n <= 125:
            header = bytes([0x82, n])
        elif n <= 0xFFFF:
            header = bytes([0x82, 126]) + struct.pack(">H", n)
        else:
            header = bytes([0x82, 127]) + struct.pack(">Q", n)
        return header + payload

    def _read_via(self, data):
        class FakeSock:
            def __init__(self):
                self.data = data

            def recv(self, n):
                out, self.data = self.data[:n], self.data[n:]
                return out

        return pc.WsReader(FakeSock())

    def test_client_frame_is_masked_and_length_correct(self):
        payload = os.urandom(200)  # 16-bit length form
        captured = {}

        class Sink:
            def sendall(self, data):
                captured["frame"] = data

        pc.ws_send_frame(Sink(), payload)
        frame = captured["frame"]
        self.assertEqual(frame[1] & 0x80, 0x80, "mask bit must be set")
        self.assertEqual(frame[1] & 0x7F, 126)
        self.assertEqual(struct.unpack(">H", frame[2:4])[0], len(payload))
        mask, body = frame[4:8], frame[8:]
        self.assertEqual(
            bytes(b ^ mask[i % 4] for i, b in enumerate(body)), payload)

    def test_server_payloads_round_trip(self):
        # Value: protects=the reader returns exactly the payload the server sent across every length form; fails_when=length parsing drifts from RFC 6455; why_new=no other test exercises the decoder; seam=none; no_claim=none beyond protects
        for size in (0, 1, 125, 126, 300):
            payload = os.urandom(size)
            fin, opcode, back = self._read_via(self._server_frame(payload)).frame()
            self.assertTrue(fin)
            self.assertEqual(opcode, 2)
            self.assertEqual(back, payload)

    def test_two_frames_split_across_one_recv(self):
        a, b = b"first", b"second"
        rd = self._read_via(self._server_frame(a) + self._server_frame(b))
        self.assertEqual(rd.frame()[1:], (2, a))
        self.assertEqual(rd.frame()[1:], (2, b))

    def test_masked_server_frame_refused(self):
        # Value: protects=the client rejects server frames carrying the RFC-forbidden mask bit; fails_when=a masked frame is accepted and its payload unmasked wrongly; why_new=server-frame validation was added to fail loud instead of forwarding garbage; seam=none; no_claim=none beyond protects
        rd = self._read_via(bytes([0x82, 0x80 | 1, 0, 0, 0, 0]) + b"x")
        with self.assertRaises(ValueError):
            rd.frame()

    def test_rsv_bits_refused(self):
        # Value: protects=RSV bits are rejected because no extension was negotiated; fails_when=a frame with extensions is parsed as if plain; why_new=fail-loud protocol validation; seam=none; no_claim=none beyond protects
        rd = self._read_via(bytes([0x82 | 0x40, 0x02]) + b"ab")
        with self.assertRaises(ValueError):
            rd.frame()

    def test_unknown_opcode_refused(self):
        # Value: protects=opcodes outside the data/control set are rejected instead of silently dropped; fails_when=an unknown opcode is swallowed; why_new=fail-loud protocol validation; seam=none; no_claim=none beyond protects
        rd = self._read_via(bytes([0x83, 0x02]) + b"ab")
        with self.assertRaises(ValueError):
            rd.frame()

    def test_fragmented_control_frame_refused(self):
        # Value: protects=RFC 6455's fragmented-control-frame prohibition is enforced; fails_when=a fin=0 ping/pong/close is accepted; why_new=control frames must arrive whole; seam=none; no_claim=none beyond protects
        rd = self._read_via(bytes([0x09, 0x02]) + b"pp")  # ping, fin=0
        with self.assertRaises(ValueError):
            rd.frame()

    def test_oversized_control_frame_refused(self):
        # Value: protects=control frames keep their 125-byte payload cap so our pong echoes stay legal; fails_when=a >125-byte ping is accepted and answered with an oversized pong; why_new=the echo path must not become a protocol violator; seam=none; no_claim=none beyond protects
        rd = self._read_via(bytes([0x89, 126]) + struct.pack(">H", 130) + b"p" * 130)
        with self.assertRaises(ValueError):
            rd.frame()

    def test_ping_replies_with_pong_opcode(self):
        captured = {}

        class Sink:
            def sendall(self, data):
                captured["frame"] = data

        pc.ws_send_frame(Sink(), b"abc", 0xA)
        self.assertEqual(captured["frame"][0] & 0x0F, 0xA)
        # pong payloads are not masked on the server side, but the encoder is
        # the client's; the mask bit is harmless for the local loopback test.

    def test_oversized_frame_refused(self):
        header = bytes([0x82, 127]) + struct.pack(">Q", 64 * 1024 * 1024)
        rd = self._read_via(header)
        with self.assertRaises(ValueError):
            rd.frame()

    def test_sixtyfour_k_payload_round_trip(self):
        # Value: protects=the 64-bit length form decodes payloads past the 16-bit boundary; fails_when=the 127-header path drifts (it was only ever exercised on its rejection path); why_new=round-trip sizes stopped at 300 bytes, so a 64k payload was never parsed; seam=none; no_claim=none beyond protects
        payload = os.urandom(65536)
        frame = bytes([0x82, 127]) + struct.pack(">Q", len(payload)) + payload
        fin, opcode, back = self._read_via(frame).frame()
        self.assertTrue(fin)
        self.assertEqual((opcode, back), (2, payload))

    def test_fin_flag_reflects_header_bit(self):
        # Value: protects=fin is read from the header bit so pump reassembly sees the server's fragmentation; fails_when=fin is hardcoded or inverted and fragments are forwarded raw; why_new=pump tests feed (fin, opcode, payload) tuples directly, so the parser's fin extraction had no data-frame test; seam=none; no_claim=none beyond protects
        rd = self._read_via(bytes([0x02, 0x03]) + b"abc")  # fin=0, binary
        self.assertEqual(rd.frame(), (False, 2, b"abc"))


    def test_expected_ws_accept_matches_rfc_example(self):
        # Value: protects=the upgrade response is verified against the RFC 6455 derivation, so a non-websocket endpoint cannot be mistaken for the session; fails_when=the accept computation drifts from the spec; why_new=no test covered the handshake verification; seam=none; no_claim=none beyond protects
        self.assertEqual(
            pc.expected_ws_accept("dGhlIHNhbXBsZSBub25jZQ=="),
            "s3pPLMBiTxaQ9kYGzzhZRbK+xOo=")


class VvEmissionTests(unittest.TestCase):
    # Value: protects=the .vv handed to the wrapper carries the bridge's local port and the full prefixed ticket, and a viewer-launch failure runs the cleanup branch; fails_when=the vv loses the ticket, points at the wrong port, or the OSError cleanup stops closing sockets; why_new=the wrapper's own tests only cover .vvs built by cv4pve-vdi, and the cleanup branch lost a duplicated rmdir in this diff; seam=none (ws_connect mocked); no_claim=network behavior, websocket is mocked
    def test_vv_carries_ticket_and_local_port(self):
        captured = {}
        closes = []

        ws_sock = mock.Mock()

        def fake_ws_connect(*args, **kwargs):
            return ws_sock, b""

        class Listener:
            def bind(self, a):
                pass

            def listen(self, n):
                pass

            def accept(self):
                raise RuntimeError("stop before pumps")

            def getsockname(self):
                return ("127.0.0.1", 45678)

            def close(self):
                closes.append("listener")

        def fake_open(path, mode="r", *a, **k):
            captured.setdefault("writes", []).append(
                captured.pop("pending", ""))
            return mock.mock_open()(path, mode, *a, **k)

        # simpler: intercept the written text through mock_open's handle
        m = mock.mock_open()
        with mock.patch.object(pc, "ws_connect", side_effect=fake_ws_connect), \
                mock.patch.object(pc.socket, "socket", return_value=Listener()), \
                mock.patch.object(pc.subprocess, "Popen", side_effect=OSError("no viewer")), \
                mock.patch("builtins.open", m):
            args = mock.Mock(host="h", node="n", vmid=101, viewer=None)
            with self.assertRaises(OSError):
                pc.bridge_and_launch({"port": "5900",
                                      "ticket": "PW:PVEVNC:rest"}, "cookie", args)
        written = "".join(c.args[0] for c in m().write.call_args_list)
        self.assertIn("port=45678", written)
        self.assertIn("password=PW:PVEVNC:rest", written)
        self.assertIn("type=vnc", written)
        self.assertIn("host=127.0.0.1", written)
        # The Popen-OSError cleanup branch closed the listener and websocket.
        self.assertIn("listener", closes)
        ws_sock.close.assert_called_once_with()


class BridgeSetupTests(unittest.TestCase):
    """bridge_and_launch setup/pump behavior with mocked sockets and viewer."""

    # Value: protects=TCP_NODELAY is pinned on the accepted socket, fragmented server messages are reassembled before forwarding, stray continuations kill the session instead of corrupting the stream, and a viewer that dies pre-connect cannot hang the launcher; fails_when=a refactor drops the option, forwards fragments raw, or accepts forever; why_new=these setup behaviors had no coverage; seam=none (ws_connect/Popen/sockets mocked); no_claim=no real TLS, PVE, or viewer behavior

    def setUp(self):
        # bridge_and_launch's finally arms the teardown flag; a leaked value
        # would make the signal-handler test order-dependent.
        pc._SHUTDOWN_STATE["tearing_down"] = False

    def test_signal_during_setup_removes_the_ticket_file(self):
        # Value: protects=the plaintext session ticket not outliving an
        # interrupt that lands after the .vv is written but before the session
        # reaches steady state, and the listener and websocket not being left
        # open; fails_when=those handles are allocated outside the try/finally
        # that releases them, so only the Popen-OSError branch cleans up and a
        # SystemExit from the signal handler leaks all three; why_new=the
        # reconnect loop walks this window once per attempt and is what makes a
        # signal land in it; seam=real mkdtemp and real file write, sockets
        # mocked, Popen raises SystemExit as the handler would; no_claim=that
        # the leaked ticket is still usable (it is one-time and already spent)
        scratch = tempfile.mkdtemp()
        real_mkdtemp = tempfile.mkdtemp
        made = []

        def spy_mkdtemp(*a, **k):
            path = real_mkdtemp(dir=scratch)
            made.append(path)
            return path

        ws_sock = mock.Mock()
        closes = []

        class Listener:
            def bind(self, a):
                pass

            def listen(self, n):
                pass

            def getsockname(self):
                return ("127.0.0.1", 45678)

            def settimeout(self, t):
                pass

            def accept(self):
                raise AssertionError("not reached")

            def close(self):
                closes.append("listener")

        pc._SHUTDOWN_STATE["tearing_down"] = False
        try:
            with mock.patch.object(pc.tempfile, "mkdtemp", spy_mkdtemp), \
                    mock.patch.object(pc, "ws_connect",
                                      return_value=(ws_sock, b"")), \
                    mock.patch.object(pc.socket, "socket",
                                      return_value=Listener()), \
                    mock.patch.object(pc.subprocess, "Popen",
                                      side_effect=SystemExit(143)):
                args = mock.Mock(host="h", node="n", vmid=101, viewer=None,
                                 validate_cert=True, reconnect=True)
                with self.assertRaises(SystemExit):
                    pc.bridge_and_launch({"port": "5900", "ticket": "TICKET"},
                                         "cookie", args)
            self.assertEqual(len(made), 1, "expected one temp dir")
            self.assertFalse(os.path.exists(made[0]),
                             "the temp dir holding the plaintext ticket "
                             "survived an interrupt during setup")
            self.assertIn("listener", closes)
            ws_sock.close.assert_called_once_with()
        finally:
            shutil.rmtree(scratch, ignore_errors=True)

    def test_teardown_leaves_signals_catchable_again(self):
        # Value: protects=the launcher being stoppable by Ctrl-C after its
        # first session, which is the whole point of a reconnecting loop;
        # fails_when=the teardown finally arms the ignore-signals flag and
        # nothing clears it, so every session after the first ignores TERM,
        # INT and HUP and only SIGKILL can stop the process; why_new=on main
        # the process exited after one session, so a stuck flag was invisible;
        # seam=bridge_and_launch with sockets, viewer and Popen mocked;
        # no_claim=that a real signal is delivered during the tail (the
        # handler tests cover what the handler does with the flag)
        pc._SHUTDOWN_STATE["tearing_down"] = False
        tcp = mock.Mock()
        reader = mock.Mock()
        reader.frame.side_effect = EOFError  # ws_to_tcp exits at once
        armed_during_tail = []
        real_unlink = os.unlink

        def spy_unlink(path):
            # Called from inside the cleanup tail, which is exactly where the
            # guard has to be armed.
            armed_during_tail.append(pc._SHUTDOWN_STATE["tearing_down"])
            return real_unlink(path)

        with mock.patch.object(pc.os, "unlink", spy_unlink):
            self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertEqual(armed_during_tail, [True],
                         "the guard was not armed while the cleanup tail ran")
        self.assertFalse(pc._SHUTDOWN_STATE["tearing_down"],
                         "tearing_down stayed set after teardown, so later "
                         "sessions would ignore every signal")

    def test_signal_during_teardown_is_still_recorded(self):
        # Value: protects=a Ctrl-C that lands inside the teardown tail being
        # honoured as a stop request instead of vanishing; fails_when=the
        # handler returns early while tearing_down is set without recording
        # the request, so the loop sees no stop and opens another console
        # right after the user asked it to stop; why_new=the early return
        # existed before the loop did, where discarding the request was
        # harmless because the process was exiting anyway; seam=the handler
        # called directly with the flag set; no_claim=that the tail itself
        # completes (the handler deliberately does not raise here)
        pc._SHUTDOWN_STATE["tearing_down"] = True
        pc._SHUTDOWN_STATE["signalled"] = False
        try:
            pc._on_signal(signal.SIGTERM, None)
        except SystemExit as exc:
            self.fail(f"teardown-window signal raised ({exc.code}) and would "
                      f"abandon the cleanup tail")
        self.assertTrue(pc._SHUTDOWN_STATE["signalled"])

    def test_signal_outside_teardown_still_raises(self):
        # Value: protects=the normal Ctrl-C path still unwinding immediately
        # rather than waiting for the session to end; fails_when=the handler
        # records and returns unconditionally, so a Ctrl-C during a long
        # session does nothing until PVE happens to drop the connection;
        # why_new=the handler grew a branch and only one side was obvious;
        # seam=the handler called directly; no_claim=the exit code being
        # meaningful to any consumer beyond the shell
        pc._SHUTDOWN_STATE["tearing_down"] = False
        pc._SHUTDOWN_STATE["signalled"] = False
        with self.assertRaises(SystemExit) as caught:
            pc._on_signal(signal.SIGTERM, None)
        self.assertEqual(caught.exception.code, 128 + signal.SIGTERM)
        self.assertTrue(pc._SHUTDOWN_STATE["signalled"])

    def _run_bridge(self, tcp, accept_fn, reader, viewer=None, recv=None,
                    sink=None, sock=None):
        # recv: optional list driving tcp_to_ws (defaults to dying at once).
        # sink: optional list that receives bridge_and_launch's return value.
        # sock: optional websocket mock, so a test can observe the CLOSE frame.
        tcp.recv.side_effect = recv if recv is not None else OSError("stop")
        if viewer is None:
            viewer = mock.Mock()
            viewer.poll.return_value = None  # alive for the accept-loop check
        viewer.wait.return_value = 0
        if sock is None:
            sock = mock.Mock()
        with mock.patch.object(pc, "ws_connect", return_value=(sock, b"")), \
                mock.patch.object(pc, "WsReader", return_value=reader), \
                mock.patch.object(pc.socket, "socket", return_value=self._listener(accept_fn)), \
                mock.patch.object(pc.subprocess, "Popen", return_value=viewer), \
                mock.patch("builtins.open", mock.mock_open()):
            args = mock.Mock(host="h", node="n", vmid=101, viewer=None,
                             validate_cert=True, reconnect=True)
            result = pc.bridge_and_launch({"port": "5900",
                                           "ticket": "PW:PVEVNC:rest"},
                                          "cookie", args)
        if sink is not None:
            sink.append(result)
        return tcp, viewer

    def _listener(self, accept_fn):
        class Listener:
            def bind(self, a):
                pass

            def listen(self, n):
                pass

            def getsockname(self):
                return ("127.0.0.1", 45678)

            def settimeout(self, t):
                pass

            def close(self):
                pass

            def accept(self):
                return accept_fn()

        return Listener()

    def _settle(self, predicate, timeout=2.0):
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.01)
        return False

    def test_nodelay_set_on_accepted_socket(self):
        reader = mock.Mock()
        reader.frame.side_effect = EOFError  # ws_to_tcp exits at once
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        tcp.setsockopt.assert_called_once_with(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def test_the_session_clock_starts_when_the_viewer_connects(self):
        # Value: protects=the retry budget's reset being measured from the
        # moment the console actually carried the viewer, which is what stops a
        # slow mint or handshake from earning a reset; fails_when=the clock
        # starts at function entry, so setup time counts as session time and a
        # slow pveproxy refills the budget without ever showing a console;
        # why_new=the reset origin moved in this change and nothing pinned
        # where the clock starts; seam=a fake clock advanced inside accept and
        # inside viewer.wait, so the returned duration is the post-accept span
        # only; no_claim=that monotonic is strictly monotonic under a mock
        clock = [0.0]
        tcp = mock.Mock()
        shutdown_seen = threading.Event()
        release = threading.Event()

        def accept():
            # Everything before the viewer connects: mint, handshake, dial-in.
            clock[0] += 500.0
            return tcp, ("127.0.0.1", 1)

        def frame():
            # The console carried the viewer for five seconds, then PVE drops.
            clock[0] += 5.0
            raise EOFError

        def recv(n):
            # Park the viewer-side pump so the drop is recorded by the
            # server-side pump, which is the path under test.
            release.wait(10.0)
            raise OSError("released")

        def wait():
            self.assertTrue(shutdown_seen.wait(5.0),
                            "the drop was never recorded")
            # A viewer that takes this long to exit after being stopped must
            # not have that time counted as console time.
            clock[0] += 500.0
            return 143

        tcp.shutdown.side_effect = lambda *a: shutdown_seen.set()
        reader = mock.Mock()
        reader.frame.side_effect = frame
        viewer = mock.Mock()
        viewer.poll.return_value = None
        viewer.wait.side_effect = wait
        sink = []
        try:
            with mock.patch.object(pc.time, "monotonic",
                                   side_effect=lambda: clock[0]):
                self._run_bridge(tcp, accept, reader, viewer=viewer,
                                 sink=sink, recv=recv)
        finally:
            release.set()
        _, _, seconds = sink[0]
        self.assertEqual(seconds, 5.0,
                         "session time must run from the accepted connection "
                         "to the observed drop, not through the viewer's exit")

    def test_a_viewer_side_read_error_is_not_a_server_drop(self):
        # Value: protects=a viewer killed or force-quit (a reset socket) from
        # being read as a PVE drop, which would reopen a console the user
        # abandoned; fails_when=the `writing` guard is dropped, so any recv
        # failure sets server_closed; why_new=the guard is new and only its
        # positive half (a failed write) was tested; seam=tcp.recv raises
        # before any ws_send succeeded, the shape of a reset; no_claim=that a
        # real reset arrives with no readable bytes first
        tcp = mock.Mock()
        # The viewer-side pump sets viewer_gone and then sends the CLOSE frame.
        # Waiting for that frame, rather than sleeping, keeps the server-side
        # EOF from being recorded as a drop before the viewer's exit is known.
        viewer_gone_announced = threading.Event()
        sock = mock.Mock()
        sock.sendall.side_effect = lambda data: viewer_gone_announced.set()

        def frame():
            self.assertTrue(viewer_gone_announced.wait(5.0),
                            "the viewer-side pump never sent its CLOSE frame")
            raise EOFError

        reader = mock.Mock()
        reader.frame.side_effect = frame
        sink = []
        _, viewer = self._run_bridge(
            tcp, lambda: (tcp, ("127.0.0.1", 1)), reader, sink=sink, sock=sock)
        _, ended, _ = sink[0]
        self.assertFalse(ended, "a viewer-side read failure with nothing "
                                "written must not be retried")
        viewer.terminate.assert_not_called()

    def test_fragmented_message_reassembled_before_forwarding(self):
        reader = mock.Mock()
        reader.frame.side_effect = [
            (False, 2, b"AAA"),
            (True, 0, b"BBB"),
            EOFError,
        ]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.sendall.call_args_list))
        tcp.sendall.assert_called_once_with(b"AAABBB")

    def test_stray_continuation_terminates_session(self):
        reader = mock.Mock()
        reader.frame.side_effect = [(True, 0, b"junk"), EOFError]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.shutdown.call_args_list))
        tcp.sendall.assert_not_called()

    def test_reassembly_is_capped(self):
        # Value: protects=reassembly cannot grow without bound on a hostile frame stream; fails_when=fragments accumulate past MAX_MESSAGE_BYTES; why_new=the per-frame 16 MiB limit does not bound a message; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [
            (False, 2, b"A" * 4),
            (True, 0, b"B" * 8),
            EOFError,
        ]
        tcp = mock.Mock()
        with mock.patch.object(pc, "_WS_MAX_MESSAGE_BYTES", 8):
            tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.shutdown.call_args_list))
        tcp.sendall.assert_not_called()

    def test_empty_first_fragment_reassembles(self):
        # Value: protects=an empty first fragment still counts as a started message; fails_when=buffer-emptiness is used as the reassembly sentinel; why_new=the sentinel regression would tear down legal sessions; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [
            (False, 2, b""),
            (True, 0, b"x"),
            EOFError,
        ]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.sendall.call_args_list))
        tcp.sendall.assert_called_once_with(b"x")

    def test_overlapping_fragment_start_rejected(self):
        # Value: protects=a new fragmented message during reassembly aborts the session instead of silently discarding the partial one; fails_when=the partial message is overwritten and the viewer renders corrupt output; why_new=silent stream corruption class; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [
            (False, 2, b"A"),
            (False, 2, b"B"),
            EOFError,
        ]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.shutdown.call_args_list))
        tcp.sendall.assert_not_called()

    def test_econnaborted_accept_is_retried(self):
        # Value: protects=a transient ECONNABORTED during accept does not kill the session; fails_when=any accept OSError is treated as fatal; why_new=macOS aborts backlog entries that RST before accept; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        tcp = mock.Mock()
        accepted = []

        def accept():
            if not accepted:
                accepted.append(1)
                raise OSError(errno.ECONNABORTED, "connection aborted")
            return (tcp, ("127.0.0.1", 1))

        tcp, _ = self._run_bridge(tcp, accept, reader)
        tcp.setsockopt.assert_called_once_with(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def test_accept_timeout_with_live_viewer_keeps_waiting(self):
        # Value: protects=an accept timeout with a live viewer keeps polling instead of killing the session; fails_when=the first timeout is treated as viewer death; why_new=only the dead-viewer timeout path had a test; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        tcp = mock.Mock()
        viewer = mock.Mock()
        viewer.poll.return_value = None  # viewer alive
        attempts = []

        def accept():
            attempts.append(1)
            if len(attempts) == 1:
                raise socket.timeout()
            return (tcp, ("127.0.0.1", 1))

        tcp, _ = self._run_bridge(tcp, accept, reader, viewer=viewer)
        self.assertEqual(len(attempts), 2)
        tcp.setsockopt.assert_called_once_with(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)

    def test_accept_fatal_oserror_terminates_viewer_and_propagates(self):
        # Value: protects=a fatal accept error tears down the just-launched viewer instead of orphaning it with a live bridge; fails_when=the OSError escapes without terminate() or teardown; why_new=only the ECONNABORTED-retry and dead-viewer paths had tests; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        viewer = mock.Mock()

        def accept():
            raise OSError(errno.EINVAL, "broken listener")

        with self.assertRaises(OSError):
            self._run_bridge(mock.Mock(), accept, reader, viewer=viewer)
        viewer.terminate.assert_called_once_with()

    def test_unfragmented_data_messages_relayed_to_viewer(self):
        # Value: protects=complete server messages (binary and text) reach the viewer untouched; fails_when=the rewritten pump forwards only fragments or drops text frames; why_new=the pump's core relay path had no test (only fragment/EOF/error paths); seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [
            (True, 2, b"AAA"),
            (True, 1, b"BBB"),
            EOFError,
        ]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(
            lambda: len(tcp.sendall.call_args_list) == 2))
        self.assertEqual(
            [c.args[0] for c in tcp.sendall.call_args_list], [b"AAA", b"BBB"])

    def test_server_close_frame_ends_session_without_forwarding(self):
        # Value: protects=the server's close frame ends the bridge and frees the viewer instead of being treated as data; fails_when=opcode 8 payload reaches tcp.sendall or the pump spins forever; why_new=session end via close frame is the normal PVE teardown and had no pump test; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [(True, 8, b"")]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.shutdown.call_args_list))
        tcp.sendall.assert_not_called()

    def test_server_ping_answered_with_pong(self):
        # Value: protects=server pings are answered with exactly one pong and server pongs are swallowed so the PVE keepalive neither starves nor corrupts the bridge; fails_when=a ping is forwarded as data or left unanswered (pveproxy drops the session); why_new=the pump's ping/pong branches had no test; seam=none (ws_send_frame observed via mock); no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [
            (True, 9, b"keepalive"),
            (True, 10, b"pong-body"),
            EOFError,
        ]
        tcp = mock.Mock()
        send = mock.Mock()
        with mock.patch.object(pc, "ws_send_frame", send):
            tcp, _ = self._run_bridge(
                tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: len(send.call_args_list) >= 2))
        data_calls = [(c.args[1], c.args[2]) for c in send.call_args_list]
        self.assertIn((b"keepalive", 0xA), data_calls)
        self.assertEqual([op for _, op in data_calls].count(0xA), 1)
        tcp.sendall.assert_not_called()

    def test_viewer_input_relayed_to_server(self):
        # Value: protects=viewer input events cross the bridge as masked binary frames to PVE; fails_when=the tcp_to_ws direction is dead and the console renders but accepts no input (the bug this tool exists to fix); why_new=the rewritten input pump had no test; seam=none (ws_send_frame observed via mock); no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        tcp = mock.Mock()
        send = mock.Mock()
        with mock.patch.object(pc, "ws_send_frame", send):
            tcp, _ = self._run_bridge(
                tcp, lambda: (tcp, ("127.0.0.1", 1)), reader,
                recv=[b"key", b"mouse", b""])
        self.assertTrue(self._settle(lambda: len(send.call_args_list) == 3))
        data_calls = [(c.args[1], c.args[2]) for c in send.call_args_list]
        self.assertEqual(data_calls, [(b"key", 2), (b"mouse", 2), (b"", 8)])

    def test_viewer_eof_sends_close_frame_to_server(self):
        # Value: protects=viewer disconnect sends the websocket close frame so PVE tears the vncproxy down instead of leaking it; fails_when=the finally close frame is dropped; why_new=the session-end-from-viewer path had no test; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        tcp = mock.Mock()
        send = mock.Mock()
        with mock.patch.object(pc, "ws_send_frame", send):
            tcp, _ = self._run_bridge(
                tcp, lambda: (tcp, ("127.0.0.1", 1)), reader, recv=[b""])
        self.assertTrue(self._settle(lambda: len(send.call_args_list) == 1))
        self.assertEqual(
            (send.call_args_list[0].args[1], send.call_args_list[0].args[2]),
            (b"", 8))
        tcp.sendall.assert_not_called()

    def test_protocol_error_names_the_violation_on_stderr(self):
        # Value: protects=a parser-level violation surfaces as the one-line protocol-error diagnostic instead of a silently dead viewer socket; fails_when=the ValueError print is dropped; why_new=mocked-reader tests assert shutdown but never the diagnosability promise; seam=none (real WsReader over a fake socket, RSV frame); no_claim=none beyond protects
        class RsvSock:
            def __init__(self):
                self.data = bytes([0xC2, 0x02]) + b"ab"  # RSV1 set, binary

            def recv(self, n):
                out, self.data = self.data[:n], self.data[n:]
                return out

        tcp = mock.Mock()
        tcp.recv.side_effect = OSError("stop")
        err = io.StringIO()
        send = mock.Mock()
        with mock.patch.object(pc, "ws_connect", return_value=(mock.Mock(), b"")), \
                mock.patch.object(pc, "WsReader",
                                  return_value=pc.WsReader(RsvSock())), \
                mock.patch.object(pc.socket, "socket",
                                  return_value=self._listener(
                                      lambda: (tcp, ("127.0.0.1", 1)))), \
                mock.patch.object(pc.subprocess, "Popen",
                                  return_value=mock.Mock(wait=lambda *_: 0)), \
                mock.patch("builtins.open", mock.mock_open()), \
                mock.patch.object(pc, "ws_send_frame", send), \
                mock.patch("sys.stderr", err):
            args = mock.Mock(host="h", node="n", vmid=101, viewer=None,
                             validate_cert=True, reconnect=True)
            pc.bridge_and_launch({"port": "5900",
                                  "ticket": "PW:PVEVNC:rest"}, "cookie", args)
        self.assertTrue(self._settle(lambda: tcp.shutdown.call_args_list))
        self.assertIn("protocol error", err.getvalue())
        self.assertIn("RSV", err.getvalue())
        tcp.sendall.assert_not_called()

    def test_interleaved_data_frame_during_reassembly_rejected(self):
        # Regression: pre-landing review — a complete data frame interleaved
        # into a fragmented message was forwarded before the reassembled one,
        # reordering server bytes on an RFB stream.
        # Found by /ship red-team review on 2026-11-13
        # Report: .gstack/qa-reports/run-20261113T205424Z
        # Value: protects=RFC 6455 5.4's no-interleaving rule is enforced for complete data frames too; fails_when=fin=1 data frames fall through mid-reassembly and reorder the stream; why_new=only the new-fragment case was rejected; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = [
            (False, 2, b"A"),
            (True, 2, b"B"),
            EOFError,
        ]
        tcp = mock.Mock()
        tcp, _ = self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader)
        self.assertTrue(self._settle(lambda: tcp.shutdown.call_args_list))
        tcp.sendall.assert_not_called()

    def test_econnaborted_storm_detects_dead_viewer(self):
        # Regression: pre-landing review — the ECONNABORTED branch never
        # polled the viewer, so a dead viewer spun the loop forever.
        # Found by /ship red-team review on 2026-11-13
        # Report: .gstack/qa-reports/run-20261113T205424Z
        # Value: protects=the abort-retry path keeps checking viewer liveness; fails_when=viewer.poll() runs only in the timeout branch and a dead viewer pins the session; why_new=the retry loop was added without its own liveness check; seam=none; no_claim=none beyond protects
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        viewer = mock.Mock()
        viewer.poll.return_value = 0  # viewer already dead

        def accept():
            raise OSError(errno.ECONNABORTED, "connection aborted")

        with mock.patch.object(pc.time, "sleep"), \
                self.assertRaises(RuntimeError) as ctx:
            self._run_bridge(mock.Mock(), accept, reader, viewer=viewer)
        self.assertIn("without connecting", str(ctx.exception))

    def test_systemexit_during_wait_terminates_viewer(self):
        # Regression: pre-landing review — pve_console's own signal path (a
        # SystemExit from viewer.wait) had no test proving the viewer is
        # terminated and teardown runs.
        # Found by /ship specialist review on 2026-11-13
        # Report: .gstack/qa-reports/run-20261113T205424Z
        # Value: protects=SIGTERM/SIGINT during the session terminates the viewer and tears the bridge down; fails_when=SystemExit skips the except BaseException path; why_new=the wrapper got this test but the launcher did not; seam=none; no_claim=no real signal delivery
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        tcp = mock.Mock()
        viewer = mock.Mock()
        viewer.wait.side_effect = SystemExit(143)
        with self.assertRaises(SystemExit):
            self._run_bridge(tcp, lambda: (tcp, ("127.0.0.1", 1)), reader,
                             viewer=viewer)
        # At least once, not exactly once: the aborting server-side pump stops
        # the viewer on its own now, and the signal path must stop it too, so
        # this scenario reaches the call from both. Terminating a viewer that
        # is already gone is a no-op the caller cannot observe.
        self.assertTrue(viewer.terminate.called,
                        "the viewer was left running after a signal")
        tcp.shutdown.assert_called()
        # The teardown guard is per-session: it must not still be armed once
        # the session is over, or a reconnecting launcher ignores every later
        # signal. This is the signal-abort path; the normal-return path is
        # pinned in test_teardown_leaves_signals_catchable_again.
        self.assertFalse(pc._SHUTDOWN_STATE["tearing_down"])

    def test_a_signaled_wrapper_reports_a_positive_status(self):
        # Value: protects=the launcher's exit status being meaningful when the
        # wrapper process it waits on is killed by a signal, since session_loop
        # hands that number straight to sys.exit and a negative one is masked
        # to a byte no caller can read; fails_when=viewer.wait's raw -N is
        # returned as-is, so a SIGKILLed wrapper exits as status 143-bytes or
        # 0 depending on the platform's masking rather than as 128+9;
        # why_new=the wrapper normalizes the viewer it waits on, and the
        # launcher's own wait on the wrapper had no equivalent until the
        # reconnect loop started reporting viewer statuses to callers;
        # seam=bridge_and_launch with the viewer mock's wait returning -9;
        # no_claim=that any particular caller distinguishes 137 from another
        # nonzero status
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        tcp = mock.Mock()
        tcp.shutdown.side_effect = lambda *a: None
        viewer = mock.Mock()
        viewer.poll.return_value = None
        viewer.wait.return_value = -9  # SIGKILL to the wrapper process

        def wait():
            # Let the server-side pump finish its teardown before reading.
            for _ in range(400):
                if tcp.shutdown.call_count:
                    return -9
                time.sleep(0.005)
            return -9

        viewer.wait.side_effect = wait
        with mock.patch.object(pc, "ws_connect",
                               return_value=(mock.Mock(), b"")), \
                mock.patch.object(pc, "WsReader", return_value=reader), \
                mock.patch.object(pc.socket, "socket",
                                  return_value=self._listener(
                                      lambda: (tcp, ("127.0.0.1", 1)))), \
                mock.patch.object(pc.subprocess, "Popen", return_value=viewer), \
                mock.patch("builtins.open", mock.mock_open()):
            args = mock.Mock(host="h", node="n", vmid=101, viewer=None,
                             validate_cert=True, reconnect=True)
            code, ended, _ = pc.bridge_and_launch(
                {"port": "5900", "ticket": "PW:PVEVNC:rest"}, "cookie", args)
        self.assertEqual(code, 137, "128+9, not a raw negative wait status")
        # The reader raising EOFError is PVE hanging up, which is a drop
        # regardless of how the wrapper process itself died.
        self.assertTrue(ended)

    def test_viewer_death_during_accept_raises(self):
        reader = mock.Mock()
        reader.frame.side_effect = EOFError
        viewer = mock.Mock()
        viewer.poll.return_value = 0  # viewer already dead

        def accept():
            raise socket.timeout()

        with self.assertRaises(RuntimeError) as ctx:
            self._run_bridge(mock.Mock(), accept, reader, viewer=viewer)
        self.assertIn("without connecting", str(ctx.exception))
        viewer.terminate.assert_called_once_with()


class KeepaliveTests(unittest.TestCase):
    # Value: protects=the console connection from being left on its last frame
    # when the peer vanishes without closing; fails_when=keepalive is never
    # switched on, a knob is left at the platform default, or one refused
    # option aborts the rest; why_new=the launcher used to have no way to
    # notice a half-open websocket at all; seam=a real loopback TCP pair, so
    # the kernel is the oracle; no_claim=that the kernel actually probes within
    # the tuned window, only that the socket is configured to

    def _tcp_pair(self):
        srv = socket.socket()
        self.addCleanup(srv.close)
        srv.bind(("127.0.0.1", 0))
        srv.listen(1)
        cli = socket.create_connection(srv.getsockname(), timeout=5)
        self.addCleanup(cli.close)
        conn, _ = srv.accept()
        self.addCleanup(conn.close)
        return conn

    def _opt(self, name, darwin):
        # CPython 3.9 does not export Darwin's idle knob, so the test spells it
        # out the same way the implementation must.
        return getattr(socket, name, darwin if sys.platform == "darwin" else None)

    def test_keepalive_probes_are_tuned_for_a_minute(self):
        conn = self._tcp_pair()
        pc._enable_keepalive(conn)
        self.assertTrue(
            conn.getsockopt(socket.SOL_SOCKET, socket.SO_KEEPALIVE),
            "SO_KEEPALIVE must be switched on")
        knobs = ((self._opt("TCP_KEEPIDLE", 0x10), 30, "idle"),
                 (self._opt("TCP_KEEPINTVL", 0x101), 10, "probe interval"),
                 (self._opt("TCP_KEEPCNT", 0x102), 3, "probe count"))
        for opt, expected, label in knobs:
            if opt is None:
                continue
            with self.subTest(knob=label):
                self.assertEqual(
                    conn.getsockopt(socket.IPPROTO_TCP, opt), expected,
                    f"the {label} must be tuned, not left at the platform "
                    "default")

    def test_a_refused_option_does_not_stop_the_others(self):
        # A platform that refuses one knob (an older kernel, a socket type that
        # does not take it) must still get the rest, and a console must never
        # fail because a keepalive knob was rejected.
        refused = (socket.IPPROTO_TCP, self._opt("TCP_KEEPINTVL", 0x101))
        attempted = []

        def record(level, opt, value):
            attempted.append((level, opt, value))
            if (level, opt) == refused:
                raise OSError(errno.ENOPROTOOPT, "not here")

        sock = mock.Mock()
        sock.setsockopt.side_effect = record
        pc._enable_keepalive(sock)  # the refusal must not escape
        self.assertIn((socket.SOL_SOCKET, socket.SO_KEEPALIVE, 1), attempted,
                      "keepalive must still be switched on")
        count = self._opt("TCP_KEEPCNT", 0x102)
        if count is not None:
            # The count knob comes after the interval knob in the helper, so a
            # helper that returned on the refusal would never reach it.
            self.assertIn((socket.IPPROTO_TCP, count, 3), attempted,
                          "a refused option must not abort the later ones")


class WsConnectTests(unittest.TestCase):
    # Value: protects=the upstream socket disables Nagle and arms keepalive before the TLS upgrade; fails_when=an option is dropped or moved after the handshake; why_new=the diff's first NODELAY call site had no coverage and keepalive is what finds a silently dead console; seam=none (create_connection/ssl mocked); no_claim=no real TLS handshake

    def test_nodelay_set_before_tls_wrap(self):
        raw = mock.Mock()
        ctx = mock.Mock()
        ctx.wrap_socket.return_value = raw
        key = base64.b64encode(b"\x01" * 16).decode()
        accept = pc.expected_ws_accept(key)
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode()
        raw.recv.side_effect = [response]
        order = []
        ctx.wrap_socket.side_effect = lambda *a, **k: (
            order.append("wrap"), raw)[1]
        with mock.patch.object(pc.socket, "create_connection", return_value=raw), \
                mock.patch.object(pc.ssl, "create_default_context", return_value=ctx), \
                mock.patch.object(pc, "_enable_keepalive",
                                  side_effect=lambda sock: order.append("keepalive")) as keepalive, \
                mock.patch.object(pc.os, "urandom", return_value=b"\x01" * 16):
            sock, rest = pc.ws_connect("h", 8006, "n", 1,
                                       {"port": "5900", "ticket": "T"},
                                       "cookie", validate_cert=False)
        self.assertIs(sock, raw)
        self.assertEqual(rest, b"")
        raw.setsockopt.assert_called_once_with(
            socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        # Armed on the socket that becomes the console, and before the upgrade
        # request goes out, so a peer that is already gone is found by probes
        # rather than by waiting for a FIN that never comes.
        keepalive.assert_called_once_with(raw)
        # wrap_socket returns the same raw socket, so a call-argument check
        # cannot tell the order; both calls are recorded on one timeline.
        self.assertEqual(order, ["keepalive", "wrap"],
                         "keepalive must be armed before the TLS wrap")
        # The option must be applied before any upgrade I/O happens.
        setsockopt_pos = raw.mock_calls.index(
            mock.call.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1))
        sendall_pos = raw.mock_calls.index(mock.call.sendall(mock.ANY))
        self.assertLess(setsockopt_pos, sendall_pos,
                        "NODELAY must be set before the upgrade request")

    def _connect(self, validate_cert, err):
        raw = mock.Mock()
        ctx = mock.Mock()
        ctx.wrap_socket.return_value = raw
        key = base64.b64encode(b"\x01" * 16).decode()
        response = (
            "HTTP/1.1 101 Switching Protocols\r\n"
            f"Sec-WebSocket-Accept: {pc.expected_ws_accept(key)}\r\n\r\n"
        ).encode()
        raw.recv.side_effect = [response]
        with mock.patch.object(pc.socket, "create_connection", return_value=raw), \
                mock.patch.object(pc.ssl, "create_default_context", return_value=ctx), \
                mock.patch.object(pc.os, "urandom", return_value=b"\x01" * 16), \
                mock.patch("sys.stderr", err):
            return pc.ws_connect("h", 8006, "n", 1,
                                 {"port": "5900", "ticket": "T"},
                                 "cookie", validate_cert), ctx

    def test_insecure_mode_warns_cookie_rides_unvalidated(self):
        # Value: protects=--insecure prints the one-line warning naming the root cookie risk; fails_when=the warning is dropped and unvalidated use is silent; why_new=the warning text changed with the default flip and no test read it; seam=none; no_claim=no real TLS handshake
        err = io.StringIO()
        sock, _ = self._connect(False, err)
        self.assertIsNotNone(sock)
        self.assertIn("root session cookie", err.getvalue())
        self.assertIn("--insecure", err.getvalue())

    def test_validate_cert_pins_strict_tls_context(self):
        # Value: protects=the default path demands a valid, hostname-matched certificate; fails_when=CERT_REQUIRED or check_hostname is dropped and the root cookie becomes MITM-readable by default; why_new=the strict branch had no test (only the insecure branch ran); seam=none; no_claim=no real TLS handshake
        err = io.StringIO()
        _, ctx = self._connect(True, err)
        self.assertEqual(ctx.verify_mode, ssl.CERT_REQUIRED)
        self.assertIs(ctx.check_hostname, True)
        self.assertEqual(err.getvalue(), "")

    # Regression: pre-landing review — cert failures and other handshake
    # failures must not share one message that coaches users into --insecure.
    # Found by /ship red-team review on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=only certificate failures suggest --insecure; a downgrade or cipher failure gets a neutral message; fails_when=any SSLError recommends disabling validation (an active MITM could be the cause); why_new=the translation branch had zero coverage and conflated both classes; seam=none; no_claim=no real TLS handshake
    def test_cert_failure_suggests_insecure(self):
        raw, ctx = mock.Mock(), mock.Mock()
        ctx.wrap_socket.side_effect = ssl.SSLCertVerificationError(
            1, "[SSL: CERTIFICATE_VERIFY_FAILED] certificate verify failed")
        with mock.patch.object(pc.socket, "create_connection", return_value=raw), \
                mock.patch.object(pc.ssl, "create_default_context", return_value=ctx), \
                self.assertRaises(RuntimeError) as caught:
            pc.ws_connect("h", 8006, "n", 1, {"port": "5900", "ticket": "T"},
                          "cookie", validate_cert=True)
        self.assertIn("--insecure", str(caught.exception))
        self.assertNotIsInstance(caught.exception, ssl.SSLError)

    def test_other_tls_failure_does_not_suggest_insecure(self):
        raw, ctx = mock.Mock(), mock.Mock()
        ctx.wrap_socket.side_effect = ssl.SSLError(
            1, "[SSL: WRONG_VERSION_NUMBER] wrong version number")
        with mock.patch.object(pc.socket, "create_connection", return_value=raw), \
                mock.patch.object(pc.ssl, "create_default_context", return_value=ctx), \
                self.assertRaises(RuntimeError) as caught:
            pc.ws_connect("h", 8006, "n", 1, {"port": "5900", "ticket": "T"},
                          "cookie", validate_cert=True)
        self.assertNotIn("--insecure", str(caught.exception))
        self.assertIn("TLS handshake", str(caught.exception))

    # Regression: ship adversarial pass — the upgrade gate matched " 101 "
    # anywhere in the status line, so a reason phrase containing it passed.
    # Found by /ship adversarial review on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=the upgrade verdict parses the status code by position; fails_when=a non-101 response with 101 inside its reason phrase passes the gate; why_new=the gate was a substring hunt behind a real accept-key check; seam=none; no_claim=the accept-key check still stops an actual impostor
    def test_upgrade_refusal_parses_code_by_position(self):
        raw, ctx = mock.Mock(), mock.Mock()
        ctx.wrap_socket.return_value = raw
        key = base64.b64encode(b"\x01" * 16).decode()
        accept = pc.expected_ws_accept(key)
        response = (
            "HTTP/1.1 500 Internal 101 Error\r\n"
            f"Sec-WebSocket-Accept: {accept}\r\n\r\n"
        ).encode()
        raw.recv.side_effect = [response]
        with mock.patch.object(pc.socket, "create_connection", return_value=raw), \
                mock.patch.object(pc.ssl, "create_default_context", return_value=ctx), \
                mock.patch.object(pc.os, "urandom", return_value=b"\x01" * 16), \
                self.assertRaises(RuntimeError) as caught:
            pc.ws_connect("h", 8006, "n", 1, {"port": "5900", "ticket": "T"},
                          "cookie", validate_cert=True)
        self.assertIn("refused", str(caught.exception))

    def test_sighup_gets_the_teardown_handler(self):
        # Regression: ship adversarial pass — terminal close (SIGHUP) kept the
        # default disposition and skipped every cleanup path.
        # Found by /ship adversarial review on 2026-11-13
        # Report: .gstack/qa-reports/run-20261113T205424Z
        # Value: protects=the most common abrupt death runs the teardown; fails_when=SIGHUP keeps its default kill disposition; why_new=only TERM/INT were wired; seam=none; no_claim=no real signal delivery
        with mock.patch.object(pc, "mint", side_effect=ValueError("stop")), \
                mock.patch.object(pc.signal, "signal") as install, \
                self.assertRaises(ValueError):
            pc.main(["--host", "h", "--node", "pve", "--vmid", "1"])
        installed = {c.args[0]: c.args[1] for c in install.call_args_list}
        self.assertIs(installed[signal.SIGTERM], pc._on_signal)
        self.assertIs(installed[signal.SIGINT], pc._on_signal)
        self.assertIs(installed[signal.SIGHUP], pc._on_signal)


class MintTests(unittest.TestCase):
    # Value: protects=the one-time VNC ticket never reaches stderr/logs on the mint failure path and missing pvesh keys fail with a diagnostic instead of a bare KeyError; fails_when=pvesh JSON is echoed or a missing key escapes unhandled; why_new=the failure path previously echoed ticket-bearing JSON; seam=none (ssh mocked); no_claim=no real ssh/pvesh behavior

    def _mint_with(self, stdout):
        with mock.patch.object(pc.subprocess, "check_output",
                               return_value=stdout):
            return pc.mint("h", "n", "1")

    def test_failure_path_does_not_echo_output(self):
        leaky = b'{"ticket":"SECRETONE","port":"5900"}'  # no ticket line
        with self.assertRaises(RuntimeError) as ctx:
            self._mint_with(leaky)
        self.assertNotIn("SECRETONE", str(ctx.exception))

    def test_missing_keys_fail_with_diagnostic(self):
        out = b'{"ticket":"T"}\nPVE:apiticket'  # port missing
        with self.assertRaises(RuntimeError) as ctx:
            self._mint_with(out)
        self.assertIn("port", str(ctx.exception))

    def test_success_returns_vnc_and_cookie(self):
        vnc, cookie = self._mint_with(b'{"port":"5900","ticket":"T"}\nPVE:apiticket')
        self.assertEqual(vnc["ticket"], "T")
        # The API cookie keeps its PVE: prefix; only the JSON body is parsed.
        self.assertEqual(cookie, "PVE:apiticket")

    # Regression: ISSUE-001 — ssh failures surfaced as a raw CalledProcessError
    # traceback instead of the one-line error contract.
    # Found by /qa on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=ssh dial/auth failures and pvesh hangs surface as a one-line RuntimeError; fails_when=CalledProcessError or TimeoutExpired escapes mint; why_new=probe 005 reproduced the traceback against an unreachable host; seam=none; no_claim=none beyond protects
    def test_ssh_failure_translates_to_runtime_error(self):
        with mock.patch.object(pc.subprocess, "check_output",
                               side_effect=subprocess.CalledProcessError(255, "ssh")), \
                self.assertRaises(RuntimeError) as ctx:
            pc.mint("h", "n", "1")
        self.assertIn("ssh", str(ctx.exception))
        self.assertNotIsInstance(ctx.exception, subprocess.CalledProcessError)

    def test_ssh_timeout_translates_to_runtime_error(self):
        with mock.patch.object(pc.subprocess, "check_output",
                               side_effect=subprocess.TimeoutExpired("ssh", 30)), \
                self.assertRaises(RuntimeError) as ctx:
            pc.mint("h", "n", "1")
        self.assertIn("timed out", str(ctx.exception))

    # Regression: coverage audit flagged malformed pvesh JSON escaping as a
    # JSONDecodeError traceback instead of the one-line error contract.
    # Found by /ship coverage audit on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=a non-JSON pvesh body (ticket line present) surfaces as a one-line RuntimeError without echoing the body; fails_when=json.loads raises through mint; why_new=the traceback can leak the ticket-bearing body on the failure path; seam=none; no_claim=none beyond protects
    def test_malformed_json_translates_to_runtime_error(self):
        with mock.patch.object(pc.subprocess, "check_output",
                               return_value=b'{"ticket":"SECRETONE"\nPVE:apiticket'), \
                self.assertRaises(RuntimeError) as ctx:
            pc.mint("h", "n", "1")
        self.assertIn("non-JSON", str(ctx.exception))
        self.assertNotIn("SECRETONE", str(ctx.exception))

    # Regression: pre-landing review — a valid-JSON non-object pvesh body
    # raised AttributeError past the one-line error contract.
    # Found by /ship specialist review on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=a non-object JSON body surfaces as a one-line RuntimeError; fails_when=vnc.get is called on a list/scalar; why_new=MintTests only covered dict bodies; seam=none; no_claim=none beyond protects
    def test_non_dict_json_translates_to_runtime_error(self):
        for body in (b'[1,2]\nPVE:apiticket', b'"ok"\nPVE:apiticket',
                     b'null\nPVE:apiticket'):
            with mock.patch.object(pc.subprocess, "check_output",
                                   return_value=body), \
                    self.assertRaises(RuntimeError) as ctx:
                pc.mint("h", "n", "1")
            self.assertIn("unexpected JSON", str(ctx.exception))
            self.assertNotIn("apiticket", str(ctx.exception))

    # Regression: pre-landing review — non-UTF-8 ssh output raised
    # UnicodeDecodeError past the one-line error contract.
    # Found by /ship red-team review on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=undecodable ssh output surfaces as a one-line RuntimeError; fails_when=UnicodeDecodeError escapes mint; why_new=every other mint failure mode was covered but this one; seam=none; no_claim=none beyond protects
    def test_non_utf8_output_translates_to_runtime_error(self):
        with mock.patch.object(pc.subprocess, "check_output",
                               return_value=b"\xff\xfe junk\nPVE:apiticket"), \
                self.assertRaises(RuntimeError) as ctx:
            pc.mint("h", "n", "1")
        self.assertIn("non-UTF-8", str(ctx.exception))
        self.assertNotIn("apiticket", str(ctx.exception))


class ArgTests(unittest.TestCase):
    def test_missing_required_argument_exits(self):
        with self.assertRaises(SystemExit):
            pc.main(["--host", "h"])

    def test_minimal_triple_reaches_mint(self):
        # Value: protects=--host/--node/--vmid are all required and sufficient to reach minting; fails_when=argparse rejects a valid triple or ignores a required flag; why_new=contract for the CLI surface; seam=none; no_claim=none beyond protects
        # mint raises ValueError, which main does not translate, so it must
        # propagate to prove the flow reached minting (RuntimeError now maps
        # to the one-line exit-2 path).
        with mock.patch.object(pc, "mint", side_effect=ValueError("stop-here")), \
                mock.patch.object(pc.signal, "signal"), \
                self.assertRaises(ValueError) as ctx:
            pc.main(["--host", "h", "--node", "n", "--vmid", "1"])
        self.assertEqual(str(ctx.exception), "stop-here")

    def test_runtime_error_prints_one_line_and_exits_2(self):
        # Value: protects=minting/setup failures surface as a one-line diagnostic with exit 2, not a traceback; fails_when=RuntimeError escapes main; why_new=routine misconfigurations were stacking tracebacks on the wrapper's clean errors; seam=none; no_claim=none beyond protects
        with mock.patch.object(pc, "mint", side_effect=RuntimeError("boom")), \
                mock.patch.object(pc.signal, "signal"), \
                mock.patch("sys.stderr", new=io.StringIO()) as err:
            rc = pc.main(["--host", "h", "--node", "n", "--vmid", "1"])
        self.assertEqual(rc, 2)
        self.assertEqual(err.getvalue(), "error: boom\n")

    def test_insecure_flag_skips_cert_validation(self):
        # Value: protects=--insecure reaches the websocket as validate_cert=False; fails_when=the flag wiring drops and self-signed hosts cannot connect at all; why_new=the PR's headline flag had no wiring test; seam=none (mint/bridge_and_launch mocked); no_claim=none beyond protects
        br = mock.Mock(return_value=(0, False, 0.0))
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "T"},
                                             "PVE:cookie")), \
                mock.patch.object(pc, "bridge_and_launch", br), \
                mock.patch.object(pc.signal, "signal"):
            rc = pc.main(["--host", "h", "--node", "n", "--vmid", "1",
                          "--insecure"])
        self.assertEqual(rc, 0)
        self.assertIs(br.call_args.args[2].validate_cert, False)

    def test_default_validates_certificate(self):
        # Value: protects=the secure default reaches the websocket as validate_cert=True when no flags are given; fails_when=the default flips to insecure and the root cookie rides unvalidated connections; why_new=the PR's security default flip had no wiring test; seam=none; no_claim=none beyond protects
        br = mock.Mock(return_value=(0, False, 0.0))
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "T"},
                                             "PVE:cookie")), \
                mock.patch.object(pc, "bridge_and_launch", br), \
                mock.patch.object(pc.signal, "signal"):
            rc = pc.main(["--host", "h", "--node", "n", "--vmid", "1"])
        self.assertEqual(rc, 0)
        self.assertIs(br.call_args.args[2].validate_cert, True)

    # Regression: coverage audit flagged socket/TLS failures bypassing the
    # one-line error contract (ConnectionRefusedError is an OSError, not a
    # RuntimeError).
    # Found by /ship coverage audit on 2026-11-13
    # Report: .gstack/qa-reports/run-20261113T205424Z
    # Value: protects=connection-level failures surface as a one-line error with exit 2; fails_when=OSError escapes main; why_new=a refused host is the most common real-world failure and previously printed a traceback; seam=none; no_claim=none beyond protects
    def test_connection_failure_prints_one_line_and_exits_2(self):
        with mock.patch.object(pc, "mint",
                               side_effect=ConnectionRefusedError("refused")), \
                mock.patch.object(pc.signal, "signal"), \
                mock.patch("sys.stderr", new=io.StringIO()) as err:
            rc = pc.main(["--host", "h", "--node", "n", "--vmid", "1"])
        self.assertEqual(rc, 2)
        self.assertEqual(err.getvalue(), "error: refused\n")

    def test_node_charset_boundaries(self):
        # Regression: pre-landing review — --node was interpolated raw into
        # the HTTP request line; CRLF could smuggle headers into the upgrade.
        # Found by /ship security specialist on 2026-11-13
        # Report: .gstack/qa-reports/run-20261113T205424Z
        # Value: protects=the node name is DNS-label shaped before it reaches ssh or the request line; fails_when=CRLF, shell metacharacters, empty, unicode, or over-long names pass through; why_new=mint shlex.quoted the ssh path but the request line stayed unvalidated; seam=none; no_claim=none beyond protects
        for node in ("pve", "a" * 63):  # accepted shapes
            with mock.patch.object(pc, "mint",
                                   side_effect=ValueError("stop-here")), \
                    mock.patch.object(pc.signal, "signal"), \
                    self.assertRaises(ValueError):
                pc.main(["--host", "h", "--node", node, "--vmid", "1"])
        for node in ("", ".pve", "-pve", "a" * 64, "nøde", "a b",
                     "a\r\nX-Evil: 1"):
            with self.assertRaises(SystemExit):
                pc.main(["--host", "h", "--node", node, "--vmid", "1"])

    def test_signal_during_teardown_is_ignored(self):
        # Regression: pre-landing review — a second signal while the teardown
        # finally ran raised SystemExit from the handler and abandoned the
        # cleanup tail (the .vv unlink).
        # Found by /ship red-team review on 2026-11-13
        # Report: .gstack/qa-reports/run-20261113T205424Z
        # Value: protects=repeat TERM/Ctrl-C cannot abort the .vv cleanup halfway; fails_when=the handler raises unconditionally during teardown; why_new=the ticket-bearing .vv could survive on disk; seam=none; no_claim=no real signal delivery
        with self.assertRaises(SystemExit) as first:
            pc._on_signal(15, None)
        self.assertEqual(first.exception.code, 143)
        old = pc._SHUTDOWN_STATE["tearing_down"]
        pc._SHUTDOWN_STATE["tearing_down"] = True
        try:
            pc._on_signal(15, None)  # must not raise
        finally:
            pc._SHUTDOWN_STATE["tearing_down"] = old
            pc._SHUTDOWN_STATE["signalled"] = False


class PumpDiscriminationTests(unittest.TestCase):
    """Which pump stops first decides whether a session looks dropped or closed.

    # Value: protects=ended_by_server being true only when PVE hung up, so the
    # launcher retries a dropped console and leaves a dismissed one alone;
    # fails_when=the CLOSE frame the launcher itself sends on a viewer close is
    # read as the server dropping the session; seam=ws_connect, WsReader, the
    # listener, Popen, and ws_send_frame mocked, with each pump's teardown
    # observed rather than slept on; no_claim=no real PVE, websocket, or viewer
    # behavior
    """

    def setUp(self):
        pc._SHUTDOWN_STATE["tearing_down"] = False
        pc._SHUTDOWN_STATE["signalled"] = False

    def _settled(self, predicate, timeout=2.0):
        """Wait for a pump to reach a visible state rather than sleeping a
        fixed margin, so a loaded runner cannot read a flag before the pump
        that sets it has run."""
        deadline = time.monotonic() + timeout
        while time.monotonic() < deadline:
            if predicate():
                return True
            time.sleep(0.005)
        self.fail(f"pump did not reach the expected state within {timeout}s")

    def _parked_tcp(self):
        """A socket mock whose viewer-side read parks until the server-side pump
        shuts it down. An unset recv returns a truthy Mock forever, and
        tcp_to_ws then spins on it, burning a core until the socket is closed
        and starving whichever test runs next."""
        tcp = mock.Mock()

        def recv(n):
            for _ in range(400):
                if tcp.shutdown.call_count:
                    raise OSError("socket torn down by the pump")
                time.sleep(0.005)
            raise OSError("gave up waiting")

        tcp.recv.side_effect = recv
        tcp.shutdown.side_effect = lambda *a: None
        return tcp

    def _listener(self, tcp):
        class Listener:
            def bind(self, a):
                pass

            def listen(self, n):
                pass

            def getsockname(self):
                return ("127.0.0.1", 45678)

            def settimeout(self, t):
                pass

            def close(self):
                pass

            def accept(self):
                return tcp, ("127.0.0.1", 1)

        return Listener()

    def test_server_hangup_reports_a_droppable_session(self):
        # Value: protects=a PVE-side hangup being flagged for retry;
        # fails_when=the flag is never set, or the viewer-close path also
        # sets it; why_new=retrying is new behavior and depends entirely on
        # this signal; seam=reader raises EOFError, recv blocks until the
        # server pump has torn the socket down; no_claim=real PVE behavior
        tcp = mock.Mock()

        def recv(n):
            # Stay parked until the server-side pump has run its finally, so
            # the viewer-side pump cannot set its own flag first.
            for _ in range(400):
                if tcp.shutdown.call_count:
                    raise OSError("socket torn down by the pump")
                time.sleep(0.005)
            raise OSError("gave up waiting")

        tcp.recv.side_effect = recv
        tcp.shutdown.side_effect = lambda *a: None
        reader = mock.Mock()
        reader.frame.side_effect = EOFError

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            return None

        # viewer.wait must not return before the pump has recorded the drop;
        # the pump's finally shuts tcp, so wait for that.
        def wait():
            for _ in range(400):
                if tcp.shutdown.call_count:
                    return 0
                time.sleep(0.005)
            return 0

        viewer_wait = wait
        code, ended, _ = self._run_with_wait(reader, tcp, sent, viewer_wait)
        self.assertEqual(code, 0)
        self.assertTrue(ended, "a server hangup must be flagged for reconnect")

    def test_a_server_drop_stops_the_viewer_it_is_replacing(self):
        # Value: protects=the reconnect actually starting when PVE ends the
        # session before the RFB handshake completes, the shape of a bridge
        # torn down while the viewer is still negotiating. The viewer reports
        # that as a fatal error and, with its alert on, paints a modal dialog
        # instead of exiting, so viewer.wait() would hold the launcher until a
        # person dismissed a dialog about a session they were not told about;
        # fails_when=the pump records the drop and closes the socket but leaves
        # the viewer process alone, so the loop cannot re-mint until the alert
        # is dismissed; why_new=the pump's teardown only ever shut the socket,
        # which is enough for a viewer that reached the framebuffer and not
        # enough for one that never did; seam=the drop scenario's pump teardown
        # observed, and the viewer mock's terminate counted; no_claim=that a
        # real TigerVNC alert was painted here (no viewer process is involved),
        # or that terminate is called exactly once rather than at least once
        tcp = self._parked_tcp()
        reader = mock.Mock()
        reader.frame.side_effect = EOFError

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            return None

        def wait():
            # The pump's finally both shuts the socket and stops the viewer.
            self._settled(lambda: tcp.shutdown.call_count)
            return 0

        viewer = mock.Mock()
        viewer.poll.return_value = None
        code, ended, _ = self._run_with_wait(reader, tcp, sent, wait,
                                             viewer=viewer)
        self.assertTrue(ended)
        self.assertEqual(code, 0)
        viewer.terminate.assert_called_once_with()

    def test_a_single_shot_drop_leaves_the_viewer_its_own_status(self):
        # Value: protects=--no-reconnect reporting what the viewer reported,
        # which is the contract the flag documents, on the ordinary drop where
        # the viewer exits by itself a moment after the socket closes;
        # fails_when=the stuck-viewer terminate is sent regardless of the flag,
        # so the launcher's own SIGTERM becomes the reported status (143) on
        # every drop and the viewer's real number is lost; why_new=the terminate
        # exists to unblock a reconnecting loop, and --no-reconnect has no loop
        # to unblock; seam=the drop scenario replayed with reconnect=False and
        # a viewer mock still reporting itself running at the pump's teardown,
        # the shape that would otherwise be reaped; no_claim=that a real viewer
        # is still alive at that instant in production
        tcp = self._parked_tcp()
        reader = mock.Mock()
        reader.frame.side_effect = EOFError

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            return None

        def wait():
            self._settled(lambda: tcp.shutdown.call_count)
            return 7  # the viewer's own status

        viewer = mock.Mock()
        viewer.poll.return_value = None
        code, ended, _ = self._run_with_wait(reader, tcp, sent, wait,
                                             viewer=viewer, reconnect=False)
        self.assertTrue(ended)
        self.assertEqual(code, 7, "the launcher replaced the viewer's status")
        viewer.terminate.assert_not_called()

    def test_a_failed_pong_write_is_reported_as_a_drop(self):
        # Value: protects=a console from sitting dead on screen when PVE's end
        # disappears while the server-side pump is answering a ping;
        # fails_when=the ping reply's write is unguarded, so its OSError lands
        # in the pump's blanket OSError handler, which records nothing, and the
        # launcher reads the absence of a flag as "the user closed the window";
        # why_new=the write-side failure was classified in tcp_to_ws only, and
        # this pump also writes when it replies to a ping; seam=reader yields a
        # PING frame then blocks, ws_send_frame raises OSError for the PONG,
        # and the pump's teardown shutdown is what releases recv;
        # no_claim=that PVE pings on any particular schedule
        tcp = mock.Mock()
        tcp.shutdown.side_effect = lambda *a: None
        released = threading.Event()

        def recv(n):
            # Park until the server-side pump has run its finally, so the
            # viewer-side pump cannot record its own flag first.
            for _ in range(400):
                if tcp.shutdown.call_count:
                    raise OSError("socket torn down by the pump")
                time.sleep(0.005)
            raise OSError("gave up waiting")

        tcp.recv.side_effect = recv
        reader = mock.Mock()

        def frame():
            if not pong_sent.is_set():
                pong_sent.set()
                return (True, pc._WS_OP_PING, b"")
            # Stay parked so this pump's only exit is the failed PONG write.
            released.wait(5)
            raise EOFError

        pong_sent = threading.Event()
        reader.frame.side_effect = frame

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            if opcode == pc._WS_OP_PONG:
                raise OSError(32, "Broken pipe")

        def wait():
            for _ in range(400):
                if tcp.shutdown.call_count:
                    return 0
                time.sleep(0.005)
            return 0

        try:
            code, ended, _ = self._run_with_wait(reader, tcp, sent, wait)
        finally:
            released.set()
        self.assertEqual(code, 0)
        self.assertTrue(ended, "a websocket write failure is PVE going away, "
                               "not the user closing the window")

    def test_a_protocol_violation_is_reported_as_a_drop(self):
        # Value: protects=a session that the server desynchronized from being
        # mistaken for one the user dismissed; fails_when=the ValueError handler
        # prints and returns without recording a reason, so the caller sees no
        # flag and leaves a dead console with no reconnect; why_new=the
        # discrimination was built around EOF and CLOSE shapes, and a framing
        # violation is a third exit that also was not the user's doing;
        # seam=reader raises ValueError, recv parked until the pump's teardown
        # shutdown; no_claim=that the bridge could have kept carrying frames
        # after the violation
        tcp = mock.Mock()
        tcp.shutdown.side_effect = lambda *a: None

        def recv(n):
            for _ in range(400):
                if tcp.shutdown.call_count:
                    raise OSError("socket torn down by the pump")
                time.sleep(0.005)
            raise OSError("gave up waiting")

        tcp.recv.side_effect = recv
        reader = mock.Mock()
        reader.frame.side_effect = ValueError(
            "data frame during message reassembly")

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            return None

        def wait():
            for _ in range(400):
                if tcp.shutdown.call_count:
                    return 0
                time.sleep(0.005)
            return 0

        captured = io.StringIO()
        with contextlib.redirect_stderr(captured):
            code, ended, _ = self._run_with_wait(reader, tcp, sent, wait)
        self.assertEqual(code, 0)
        self.assertTrue(ended, "a protocol violation was not the user closing "
                               "the window")
        self.assertIn("protocol error", captured.getvalue())

    def test_viewer_close_is_not_reported_as_a_server_drop(self):
        # Value: protects=a console the user closed from being reopened, even
        # though the launcher's own CLOSE frame makes PVE say goodbye right
        # after, and that a closed window is never answered by a signal to the
        # viewer process; fails_when=the goodbye CLOSE frame is treated as a
        # server-initiated drop, or the drop-only terminate widens into a
        # blanket one on every pump exit; why_new=this is the false-positive
        # that would make the feature feel broken; seam=recv returns EOF first,
        # and the reader only raises once the CLOSE frame has gone out;
        # no_claim=real viewer behavior
        tcp = mock.Mock()
        tcp.recv.return_value = b""   # the viewer closed its side first
        close_sent = threading.Event()
        reader = mock.Mock()

        def frame():
            # Deterministic ordering: the viewer-side pump sets its flag in its
            # finally, which is what sends this CLOSE frame.
            close_sent.wait(5)
            raise EOFError

        reader.frame.side_effect = frame

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            if opcode == pc._WS_OP_CLOSE:
                close_sent.set()

        def wait():
            # Both pumps must have recorded their flags before the caller
            # reads them: close_sent says the viewer-side pump is done, and
            # tcp.shutdown says the server-side pump ran its finally. Polling
            # those instead of sleeping a fixed margin keeps a slow runner from
            # reading the flags early and failing a correct implementation.
            close_sent.wait(5)
            self._settled(lambda: tcp.shutdown.call_count)
            return 0

        viewer = mock.Mock()
        viewer.poll.return_value = None
        code, ended, _ = self._run_with_wait(reader, tcp, sent, wait,
                                             viewer=viewer)
        self.assertEqual(code, 0)
        self.assertFalse(ended,
                         "a viewer-initiated close must not be retried")
        viewer.terminate.assert_not_called()

    def test_websocket_write_failure_is_a_drop_not_a_closed_window(self):
        # Value: protects=a console being reopened when PVE's websocket dies
        # while the viewer is still sending keystrokes, the common shape of a
        # proxy being disposed under a live session; fails_when=the viewer-side
        # pump records every reason it stops as "the viewer went away", which
        # suppresses the drop flag and leaves a dead window on screen with no
        # reconnect; why_new=the write side of that pump is the websocket, not
        # the viewer, so the label was wrong for the failure it actually sees;
        # seam=recv yields data then ws_send raises, reader blocks; no_claim=an
        # actual EPIPE from a real peer
        tcp = mock.Mock()
        delivered = []

        def recv(n):
            if not delivered:
                delivered.append(1)
                return b"\x04\x00\x00\x01"      # viewer still sending
            for _ in range(400):
                if tcp.shutdown.call_count:
                    raise OSError("torn down")
                time.sleep(0.005)
            raise OSError("gave up")

        tcp.recv.side_effect = recv
        reader = mock.Mock()
        close_sent = threading.Event()

        def frame():
            # Stays in its read loop until the viewer-side pump has finished
            # recording why it stopped, which is the ordering that matters.
            close_sent.wait(5)
            raise EOFError

        reader.frame.side_effect = frame

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            if opcode == pc._WS_OP_BINARY:
                raise OSError(32, "Broken pipe")   # PVE's end is gone
            if opcode == pc._WS_OP_CLOSE:
                close_sent.set()

        def wait():
            # close_sent is set after the drop flag is recorded, and
            # tcp.shutdown says the server-side pump finished, so both pumps
            # are done before the caller reads the flags.
            close_sent.wait(5)
            self._settled(lambda: tcp.shutdown.call_count)
            return 0

        code, ended, _ = self._run_with_wait(reader, tcp, sent, wait)
        self.assertEqual(code, 0)
        self.assertTrue(ended,
                        "a websocket write failure is the server going away")

    def _run_with_wait(self, reader, tcp, sent, viewer_wait, viewer=None,
                       reconnect=True):
        if viewer is None:
            viewer = mock.Mock()
            viewer.poll.return_value = None
        viewer.wait.side_effect = viewer_wait
        with mock.patch.object(pc, "ws_connect",
                               return_value=(mock.Mock(), b"")), \
                mock.patch.object(pc, "WsReader", return_value=reader), \
                mock.patch.object(pc.socket, "socket",
                                  return_value=self._listener(tcp)), \
                mock.patch.object(pc.subprocess, "Popen", return_value=viewer), \
                mock.patch.object(pc, "ws_send_frame", side_effect=sent), \
                mock.patch("builtins.open", mock.mock_open()):
            args = mock.Mock(host="h", node="n", vmid=101, viewer=None,
                             validate_cert=True, reconnect=reconnect)
            return pc.bridge_and_launch({"port": "5900",
                                         "ticket": "PW:PVEVNC:rest"},
                                        "cookie", args)

    def test_close_frame_from_the_server_alone_is_a_drop(self):
        # Value: protects=a server that sends a clean CLOSE frame (rather than
        # dropping the TCP connection) being retried too; fails_when=only the
        # EOF path sets the flag; why_new=PVE's bridge closes cleanly on a
        # disposed websocket, which is the common drop shape; seam=reader
        # yields a CLOSE frame then blocks; no_claim=real PVE framing
        tcp = mock.Mock()

        def recv(n):
            for _ in range(400):
                if tcp.shutdown.call_count:
                    raise OSError("torn down")
                time.sleep(0.005)
            raise OSError("gave up")

        tcp.recv.side_effect = recv
        reader = mock.Mock()
        frames = [(True, pc._WS_OP_CLOSE, b"")]

        def frame():
            if frames:
                return frames.pop(0)
            raise EOFError

        reader.frame.side_effect = frame

        def sent(sock, payload, opcode=pc._WS_OP_BINARY):
            return None

        def wait():
            self._settled(lambda: tcp.shutdown.call_count)
            return 0

        _, ended, _ = self._run_with_wait(reader, tcp, sent, wait)
        self.assertTrue(ended)


class SessionLoopTests(unittest.TestCase):
    """Reconnect policy: what a dropped session and a closed window each do.

    # Value: protects=the launcher re-minting a ticket after PVE drops the
    # bridge, and NOT re-launching a console the user closed; fails_when=the
    # ended_by_server signal is ignored or inverted, so either a dropped
    # console sits dead on screen or a dismissed window keeps coming back;
    # why_new=single-shot sessions were the only behavior before; seam=mint,
    # bridge_and_launch, sleep, and signal all mocked; no_claim=no real PVE,
    # ssh, websocket, or viewer behavior
    """

    def setUp(self):
        pc._SHUTDOWN_STATE["tearing_down"] = False
        pc._SHUTDOWN_STATE["signalled"] = False

    def tearDown(self):
        pc._SHUTDOWN_STATE["tearing_down"] = False
        pc._SHUTDOWN_STATE["signalled"] = False

    def _args(self, **kw):
        args = mock.Mock(host="h", node="n", vmid=101, viewer=None,
                         insecure=False, reconnect=True)
        for k, v in kw.items():
            setattr(args, k, v)
        return args

    def test_server_drop_re_mints_and_rebridges(self):
        # Value: protects=a dropped console coming back with a freshly minted
        # ticket rather than a dead window; fails_when=the loop returns after
        # the first session even though ended_by_server is set; why_new=PVE
        # drops the vncproxy websocket routinely (backups, host tasks);
        # seam=mint/bridge counted; no_claim=that PVE will accept the retry
        sessions = [(0, True, 0.0), (0, False, 0.0)]
        captured = io.StringIO()
        with mock.patch.object(pc, "mint",
                               side_effect=[({"port": "5900", "ticket": "A"},
                                             "c1"),
                                            ({"port": "5901", "ticket": "B"},
                                             "c2")]) as mint, \
                mock.patch.object(pc, "bridge_and_launch",
                                  side_effect=sessions) as bridge, \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 0)
        self.assertEqual(mint.call_count, 2)
        self.assertEqual(bridge.call_count, 2)
        self.assertIn("reconnecting", captured.getvalue())
        # The second session must carry the second ticket, not the first.
        self.assertEqual(bridge.call_args_list[1].args[0]["ticket"], "B")

    def test_user_closed_window_is_not_retried(self):
        # Value: protects=a console the user dismissed staying closed;
        # fails_when=the loop retries on any exit regardless of
        # ended_by_server; why_new=an auto-reopening console is worse than a
        # dead one; seam=mint counted; no_claim=none
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "A"},
                                             "c1")) as mint, \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, False, 0.0)) as bridge:
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 0)
        self.assertEqual(mint.call_count, 1)
        self.assertEqual(bridge.call_count, 1)

    def test_nonzero_exit_code_is_passed_through(self):
        # Value: protects=the viewer's exit code reaching the caller, including
        # the 128+N shape the wrapper produces for a signaled viewer;
        # fails_when=the loop collapses every outcome to 0; why_new=scripts
        # wrap this launcher and read its status; seam=none; no_claim=none
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "A"},
                                             "c1")), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(143, False, 0.0)):
            self.assertEqual(pc.session_loop(self._args()), 143)

    def _bounded_mint(self, calls, limit, first=None):
        """A mint stub that fails loudly instead of letting a broken retry
        bound spin forever, which would hang CI rather than report."""
        def mint(*a):
            calls.append(1)
            if len(calls) > limit:
                # Not RuntimeError/OSError: session_loop must not swallow this
                # as a retryable reconnect failure.
                raise AssertionError(
                    f"session_loop exceeded {limit} mints: the retry bound is "
                    f"not stopping the loop")
            if first is not None:
                return first
            return {"port": "5900", "ticket": "T"}, "c"
        return mint

    def test_retries_are_bounded(self):
        # Value: protects=a VM that is really gone from turning the launcher
        # into an unbounded ssh-and-mint loop; fails_when=the attempt bound is
        # removed or never reached; why_new=every retry costs an ssh round trip
        # to the PVE host; seam=mint counted, sleep mocked; no_claim=the exact
        # wall-clock cost of the bound
        captured = io.StringIO()
        calls = []
        with mock.patch.object(
                pc, "mint",
                side_effect=self._bounded_mint(
                    calls, pc._RECONNECT_MAX + 1)), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)) as bridge, \
                mock.patch.object(pc.time, "sleep") as slept, \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(bridge.call_count, pc._RECONNECT_MAX + 1)
        self.assertIn("giving up", captured.getvalue())
        self.assertIn(f"dropped the session {pc._RECONNECT_MAX + 1} times, "
                      "giving up", captured.getvalue())
        # The bound is only worth having if the pause between attempts exists:
        # without the sleep, a gone VM is hammered with back-to-back mints.
        self.assertEqual(slept.call_count, pc._RECONNECT_MAX)
        self.assertEqual(slept.call_args_list,
                         [mock.call(pc._RECONNECT_DELAY_S)]
                         * pc._RECONNECT_MAX)
        # A give-up must not report success: the viewer exited 0 both times,
        # and a caller cannot tell "the user closed it" from "PVE dropped it
        # six times" off the same status.
        self.assertEqual(rc, 1)

    def test_giveup_names_each_shape_by_its_own_count(self):
        # Value: protects=the give-up line telling an operator which shape the
        # run was, when it was both shapes; fails_when=the wording is chosen
        # from `failure` alone, which is reset at the top of every iteration, so
        # a run that dropped some sessions and failed to open others claims only
        # the last attempt's shape; why_new=the message was written against a
        # single last-failure flag; seam=a scripted mix of drops and mint
        # failures, with a hard cap so a regression fails instead of hanging;
        # no_claim=which shape is more common in the field
        steps = ["drop", "drop", "fail", "drop", "fail", "drop"]
        mints = []

        def mint(*a):
            mints.append(1)
            if len(mints) > len(steps):
                raise AssertionError(
                    f"session_loop ran {len(mints)} sessions for a "
                    f"{len(steps)}-step script")
            if steps[len(mints) - 1] == "fail":
                raise RuntimeError("ssh timed out")
            return {"port": "5900", "ticket": "T"}, "c"

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 1)
        self.assertIn("dropped the session 4 times and failed to reconnect "
                      "2 times, giving up", captured.getvalue())

    def test_a_failure_run_after_a_reset_names_only_the_failures(self):
        # Value: protects=the other single-shape message, which is only
        # reachable after an earned reset clears the drop count; fails_when=a
        # reset zeroes the budget but not the counters, so a run of failures
        # after a healthy session still reports the earlier drop; why_new=the
        # counters are new and the reset has to clear them to describe the run
        # that stopped the loop; seam=one long session then pure mint failures;
        # no_claim=that PVE produces this shape often
        mints = []

        def mint(*a):
            mints.append(1)
            if len(mints) > pc._RECONNECT_MAX + 2:
                raise AssertionError("the reset did not clear the budget")
            if len(mints) == 1:
                return {"port": "5900", "ticket": "T"}, "c"
            raise RuntimeError("ssh timed out")

        def bridge(*a):
            # First session runs long enough to earn a reset, then a quick drop
            # so the next loop begins with a cleared budget.
            if len(mints) == 1:
                return 0, True, pc._RECONNECT_RESET_S + 1
            return 0, True, 0.0

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch", side_effect=bridge), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 1)
        self.assertIn("failed to reconnect "
                      f"{pc._RECONNECT_MAX} times, giving up",
                      captured.getvalue())

    def test_a_signal_inside_the_teardown_window_reports_128_plus_signum(self):
        # Value: protects=an interrupt from being reported as the viewer's
        # status, which used to make the same Ctrl-C exit 0, 130, or 143
        # depending on when it landed; fails_when=the signalled branch returns
        # `code`, so a SIGINT that arrives mid-teardown while the viewer was
        # stopped by our own SIGTERM reports 143, and one after a clean viewer
        # exit reports 0; why_new=the branch predates the reconnect loop, where
        # a wrong status was harmless because the process exited anyway;
        # seam=the bridge stub returns 143 as the viewer code and the state
        # records SIGINT; no_claim=that 130 is meaningful to anything but a shell
        pc._SHUTDOWN_STATE["signalled"] = True
        pc._SHUTDOWN_STATE["signum"] = signal.SIGINT
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "T"},
                                             "c")), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(143, True, 1.0)), \
                mock.patch.object(pc.time, "sleep"):
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 128 + signal.SIGINT)

    def test_a_signal_beats_a_viewer_that_ended_the_session(self):
        # Value: protects=one keystroke from reporting success just because the
        # viewer closed while the signal was being handled; fails_when=the
        # viewer-close return is checked before the signalled one, so a Ctrl-C
        # that arrives alongside a window close returns the viewer's 0;
        # why_new=the signalled branch moved above that return in this change;
        # seam=the bridge stub reports the viewer ended the session and the
        # state records SIGTERM; no_claim=how often the two coincide
        pc._SHUTDOWN_STATE["signalled"] = True
        pc._SHUTDOWN_STATE["signum"] = signal.SIGTERM
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "T"},
                                             "c")), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, False, 1.0)), \
                mock.patch.object(pc.time, "sleep"):
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 128 + signal.SIGTERM,
                         "a recorded signal must win over the viewer's exit")

    def test_a_multiline_reconnect_failure_stays_on_one_line(self):
        # Value: protects=the one-line-per-error contract when a PVE task
        # message carries newlines; fails_when=the failure text is interpolated
        # raw, so one reconnect failure becomes several stderr lines and the
        # one-line contract is broken; why_new=the flattening was written for
        # this path and only the no-newline case is otherwise exercised;
        # seam=mint raises a two-line message on the reconnect attempts;
        # no_claim=what PVE actually puts in such a message
        mints = []

        def mint(*a):
            mints.append(1)
            if len(mints) > pc._RECONNECT_MAX + 1:
                raise AssertionError("unbounded retry")
            if len(mints) == 1:
                return {"port": "5900", "ticket": "T"}, "c"
            raise RuntimeError("ssh failed\nVM 101 is not running")

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            pc.session_loop(self._args())
        retry_lines = [line for line in captured.getvalue().splitlines()
                       if "reconnect failed" in line]
        self.assertTrue(retry_lines, "no reconnect-failure line was printed")
        for line in retry_lines:
            self.assertIn("reconnect failed: ssh failed VM 101 is not running; "
                          "retrying", line)

    def test_the_readme_states_the_same_numbers_the_loop_uses(self):
        # Value: protects=the retry count, spacing, earned-reset window, and
        # keepalive tuning the Reconnect section promises a reader, against the
        # constants that actually decide them; fails_when=someone tunes a
        # constant and leaves the prose describing the old tuning, so an
        # operator sizing a firewall, an ssh rate limit, or a keepalive-aware
        # proxy reasons from a contract the tool no longer keeps; why_new=this
        # diff rewrote the section around a reset window and added a keepalive
        # paragraph, which is exactly the edit that lets prose and code part
        # company; seam=the sentences are read out of README.md and matched to
        # _RECONNECT_MAX, _RECONNECT_DELAY_S, _RECONNECT_RESET_S, and the three
        # keepalive constants; no_claim=that the section is well written or
        # complete, only that its numbers agree with the code
        readme = os.path.join(os.path.dirname(os.path.abspath(__file__)),
                              "README.md")
        with open(readme, encoding="utf-8") as fh:
            text = fh.read()
        # The section writes its numbers as words, so the prose is matched as
        # written and the constants are pinned beside it. Change either side
        # and this fails until both agree.
        self.assertIn("It retries five times, two seconds apart, "
                      "then gives up with status 1", text)
        self.assertEqual((pc._RECONNECT_MAX, pc._RECONNECT_DELAY_S), (5, 2.0))
        self.assertIn("for a minute or more earns a fresh allowance", text)
        self.assertEqual(pc._RECONNECT_RESET_S, 60.0)
        self.assertIn("with a 30-second idle time, a 10-second probe interval, "
                      "and three unanswered probes", " ".join(text.split()))
        self.assertEqual((pc._KEEPALIVE_IDLE_S, pc._KEEPALIVE_INTERVAL_S,
                          pc._KEEPALIVE_COUNT), (30, 10, 3))

    def test_a_long_final_session_earns_another_attempt(self):
        # Value: protects=a console that came back and worked for a minute from
        # being written off as the tail of a bad run, at the exact moment the
        # budget reads as spent; fails_when=the exhaustion check runs before the
        # reset, so the fifth reconnect's own working minute is never allowed to
        # pay for the sixth attempt and the loop quits on a healthy console;
        # why_new=the reset and the bound were checked in the order that made
        # the reset unreachable on the iteration that needed it; seam=bridge
        # returning a duration past the reset floor on the last permitted
        # attempt, mint counted so a runaway loop fails rather than hanging;
        # no_claim=that the loop keeps going forever once sessions start
        # working, only that one earned reset happens
        # Five quick drops spend the budget; the sixth session runs past the
        # reset floor and earns another attempt; the seventh ends because the
        # user closed the window, which is how the loop stops here.
        sessions = [(0, True, 0.0)] * pc._RECONNECT_MAX \
            + [(0, True, pc._RECONNECT_RESET_S + 1), (0, False, 0.0)]
        mints = []

        def mint(*a):
            mints.append(1)
            if len(mints) > len(sessions):
                raise AssertionError(
                    f"session_loop minted {len(mints)} times: an earned reset "
                    f"let the loop run past its bound")
            return {"port": "5900", "ticket": "T"}, "c"

        def bridge(*a):
            return sessions[len(mints) - 1]

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  side_effect=bridge), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(len(mints), pc._RECONNECT_MAX + 2,
                         "a working session did not earn another attempt")
        self.assertEqual(rc, 0, "a closed window must still report the viewer")
        self.assertNotIn("giving up", captured.getvalue())

    def test_no_reconnect_giveup_keeps_the_viewer_code(self):
        # Value: protects=--no-reconnect reporting what the viewer reported,
        # which is what it did before retries existed and what a caller that
        # turned the feature off expects; fails_when=the nonzero give-up status
        # is applied to the single-shot path too, changing a contract the flag
        # promises not to change; why_new=the give-up branch now returns two
        # different codes and only one was obvious; seam=bridge returning 7;
        # no_claim=the meaning of 7 to any particular caller
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "A"},
                                             "c1")), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(7, True, 0.0)), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(io.StringIO()):
            rc = pc.session_loop(self._args(reconnect=False))
        self.assertEqual(rc, 7)

    def test_a_long_session_restores_the_retry_budget(self):
        # Value: protects=a console left open for hours still reconnecting the
        # first time it genuinely needs to, since PVE ends an idle console on a
        # roughly fifteen-minute timer and a lifetime budget would be spent on
        # ordinary idle timeouts; fails_when=the attempt counter is never reset
        # for a session that clearly worked; why_new=main had no retry budget to
        # spend; seam=bridge_and_launch reporting an established duration past
        # the reset floor, sleep mocked; no_claim=the exact idle timeout PVE
        # uses
        seen = []

        def bridge(*a):
            # Each session held a working console past the reset floor before
            # the server dropped it, the way a long-lived console does.
            seen.append(len(seen))
            if len(seen) >= 2 * (pc._RECONNECT_MAX + 1):
                raise SystemExit(0)
            return 0, True, pc._RECONNECT_RESET_S + 1

        captured = io.StringIO()
        with mock.patch.object(pc, "mint",
                               side_effect=lambda *a: (
                                   {"port": "5900", "ticket": "T"}, "c")), \
                mock.patch.object(pc, "bridge_and_launch", side_effect=bridge), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured), \
                contextlib.suppress(SystemExit):
            pc.session_loop(self._args())
        self.assertGreaterEqual(len(seen), 2 * (pc._RECONNECT_MAX + 1),
                                "a working session should not drain the "
                                "budget: the loop gave up at "
                                f"{len(seen)} sessions")
        self.assertNotIn("giving up", captured.getvalue())

    def test_a_slow_setup_with_a_short_session_does_not_refill_the_budget(self):
        # Value: protects=the retry bound from being defeated by a slow path to
        # a console that then dropped immediately, the shape of a pveproxy that
        # takes a minute to answer and a guest that drops the session the moment
        # it is attached; fails_when=the loop measures the whole iteration from
        # before minting, so 61 seconds of setup plus a 1-second session reads
        # as a working console and every cycle restarts the count at 1;
        # why_new=the reset was measured from the loop's own clock, which
        # includes ticket minting, the websocket handshake, and the wait for the
        # viewer to dial in; seam=bridge_and_launch reporting a short established
        # duration while time.monotonic advances as if the iteration were slow;
        # no_claim=how long a real pveproxy takes to answer
        clock = [1_000.0]
        mints = []

        def mint(*a):
            mints.append(1)
            if len(mints) > pc._RECONNECT_MAX + 1:
                raise AssertionError(
                    f"session_loop minted {len(mints)} times: slow setup "
                    f"refilled the retry budget")
            # The whole iteration is slow: minting alone burns the reset floor.
            clock[0] += pc._RECONNECT_RESET_S + 1
            return {"port": "5900", "ticket": "T"}, "c"

        def bridge(*a):
            # The console itself was up for a second before PVE dropped it.
            return 0, True, 1.0

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  side_effect=bridge), \
                mock.patch.object(pc.time, "sleep"), \
                mock.patch.object(pc.time, "monotonic",
                                  side_effect=lambda: clock[0]), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(len(mints), pc._RECONNECT_MAX + 1)
        self.assertEqual(rc, 1)
        self.assertIn("giving up", captured.getvalue())

    def test_a_quick_failure_run_still_stops(self):
        # Value: protects=the bound still stopping a VM that is really gone,
        # where every attempt fails fast, and the give-up reporting the status
        # the README promises rather than the last mint's exception;
        # fails_when=the reset is unconditional rather than gated on the session
        # having run, so attempts never reaches the bound and the loop mints ssh
        # forever, or exhaustion re-raises and a caller sees the setup failure's
        # status instead of the retry-exhaustion one; why_new=the reset is new
        # and this is the side it must not break; seam=mint raises after the
        # first session and is capped so a runaway loop fails rather than
        # hanging; no_claim=the exact number of ssh round trips, or that status
        # 1 means anything beyond "retries ran out"
        calls = []

        def mint(*a):
            calls.append(1)
            if len(calls) > pc._RECONNECT_MAX + 1:
                raise AssertionError(
                    f"session_loop exceeded {pc._RECONNECT_MAX + 1} mints: the "
                    f"retry budget reset for a session that never ran")
            if len(calls) == 1:
                return {"port": "5900", "ticket": "T"}, "c"
            raise RuntimeError("VM 101 is not running")

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)), \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(len(calls), pc._RECONNECT_MAX + 1)
        self.assertEqual(rc, 1, "exhaustion must not report the viewer's code")
        self.assertIn("giving up", captured.getvalue())
        # One session dropped and five reconnects failed, so the line has to
        # count both rather than describe only the final failure.
        self.assertIn("dropped the session 1 time and failed to reconnect "
                      f"{pc._RECONNECT_MAX} times, giving up",
                      captured.getvalue())

    def test_slow_reconnect_failures_do_not_refill_the_budget(self):
        # Value: protects=the retry budget from refilling itself when the
        # reconnect attempts are themselves slow, which is the common shape of
        # a host that is up but wedged: each ssh round trip times out after
        # tens of seconds; fails_when=the reset measures the elapsed time of
        # whatever iteration just ended, so a failed attempt that took longer
        # than the reset floor zeroes the counter and the loop mints forever;
        # why_new=the reset was written against a session's duration and the
        # reconnect-failure path was added later, sharing the same measurement;
        # seam=time.monotonic advanced inside mint so only the failing attempts
        # are slow, and a hard cap on mints turns a runaway loop into a failure
        # rather than a hang; no_claim=the ssh timeout PVE-side latency actually
        # produces, or that a slow failing attempt is reported any differently
        # from a fast one
        clock = [1_000.0]
        mints = []

        def mint(*a):
            mints.append(1)
            if len(mints) > 40:
                raise AssertionError(
                    f"session_loop minted {len(mints)} times: a slow failing "
                    f"attempt refilled the retry budget")
            # The attempt is slow, and it never established a console.
            clock[0] += pc._RECONNECT_RESET_S + 1
            if len(mints) == 1:
                return {"port": "5900", "ticket": "T"}, "c"
            raise RuntimeError("ssh timed out")

        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)), \
                mock.patch.object(pc.time, "sleep"), \
                mock.patch.object(pc.time, "monotonic",
                                  side_effect=lambda: clock[0]), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(len(mints), pc._RECONNECT_MAX + 1)
        self.assertIn("retrying", captured.getvalue())
        # Every failure names itself on its own line as it happens, so the
        # diagnostics survive; the run then ends on the give-up, which is the
        # status the README documents for an exhausted budget.
        self.assertIn("ssh timed out", captured.getvalue())
        self.assertIn("giving up", captured.getvalue())
        self.assertEqual(rc, 1)

    def test_first_attempt_failure_is_not_retried(self):
        # Value: protects=a switched-off VM or a bad --vmid answering the plain
        # one-line error: contract immediately instead of burning five retries
        # on a mistake the user can see right away; fails_when=the loop retries
        # the very first mint, so a typo takes ten seconds to report;
        # why_new=the retry-on-failure path is new and this is its boundary;
        # seam=mint counted and raising; no_claim=the exit status main maps it
        # to
        with mock.patch.object(pc, "mint",
                               side_effect=RuntimeError("VM 999 does not "
                                                        "exist")), \
                mock.patch.object(pc, "bridge_and_launch") as bridge, \
                mock.patch.object(pc.time, "sleep"), \
                self.assertRaises(RuntimeError):
            pc.session_loop(self._args())
        self.assertEqual(bridge.call_count, 0)

    def test_a_transient_reconnect_failure_costs_an_attempt(self):
        # Value: protects=a session surviving the hiccup that dropped it, when
        # the mint or bridge fails once on the way back; fails_when=any failure
        # after the first session escapes to main, so one ssh blip ends the run
        # even though the loop exists to ride it out; why_new=main had no loop
        # to ride anything out; seam=mint succeeds, fails once, succeeds again;
        # no_claim=that every transient failure is recoverable
        calls = []

        def mint(*a):
            calls.append(1)
            if len(calls) == 2:
                raise OSError("ssh: connection reset")
            return {"port": "5900", "ticket": f"T{len(calls)}"}, "c"

        # Session one drops (that is what triggers a reconnect); the reconnect's
        # mint fails; the second attempt gets a session, which the user then
        # closes so the loop ends.
        captured = io.StringIO()
        with mock.patch.object(pc, "mint", side_effect=mint), \
                mock.patch.object(pc, "bridge_and_launch",
                                  side_effect=[(0, True, 0.0),
                                               (0, False, 0.0)]) as bridge, \
                mock.patch.object(pc.time, "sleep"), \
                contextlib.redirect_stderr(captured):
            rc = pc.session_loop(self._args())
        self.assertEqual(rc, 0)
        self.assertEqual(bridge.call_count, 2,
                         "a failed reconnect should not end the run")
        self.assertIn("reconnect failed", captured.getvalue())
        self.assertIn("connection reset", captured.getvalue())

    def test_signal_during_a_drop_stops_the_loop(self):
        # Value: protects=Ctrl-C or SIGTERM landing while the session's own
        # teardown tail runs ending the launcher instead of opening another
        # console; fails_when=the handler declines to raise during teardown
        # and also declines to record the request, so the loop sees a plain
        # server drop and reconnects; why_new=the loop made a swallowed
        # interrupt observable for the first time, and this drives a real
        # signal rather than setting the flag by hand; seam=real signal
        # delivery to this process, mint/bridge/sleep otherwise stubbed;
        # no_claim=that the signal arrives at a specific instruction
        pc._SHUTDOWN_STATE["signalled"] = False
        pc._SHUTDOWN_STATE["tearing_down"] = False
        # main() installs the handler; session_loop does not, so this test has
        # to, or the default disposition kills the test process outright.
        previous = signal.getsignal(signal.SIGTERM)
        signal.signal(signal.SIGTERM, pc._on_signal)

        def bridge(vnc, ticket, a):
            # Mirror the real finally: the ignore window is armed for the
            # cleanup tail, so a signal that lands inside it is recorded
            # without raising. The spin is only there to give the interpreter
            # a few bytecodes to run the handler in, the way several cleanup
            # syscalls would; no time.sleep, since this suite patches it.
            pc._SHUTDOWN_STATE["tearing_down"] = True
            try:
                os.kill(os.getpid(), signal.SIGTERM)
                for _ in range(20000):
                    if pc._SHUTDOWN_STATE["signalled"]:
                        break
            finally:
                pc._SHUTDOWN_STATE["tearing_down"] = False
            return 143, True, 0.0

        signalled_seen = False
        try:
            with mock.patch.object(pc, "mint",
                                   return_value=({"port": "5900",
                                                  "ticket": "A"},
                                                 "c1")), \
                    mock.patch.object(pc, "bridge_and_launch",
                                      side_effect=bridge) as br, \
                    mock.patch.object(pc.time, "sleep"):
                rc = pc.session_loop(self._args())
            signalled_seen = pc._SHUTDOWN_STATE["signalled"]
        finally:
            signal.signal(signal.SIGTERM, previous)
            pc._SHUTDOWN_STATE["signalled"] = False
            pc._SHUTDOWN_STATE["tearing_down"] = False
        self.assertTrue(signalled_seen,
                        "the handler did not record a teardown-window signal")
        self.assertEqual(br.call_count, 1,
                         "the loop reopened a console after a real SIGTERM")
        self.assertEqual(rc, 143)

    def test_signal_handler_records_the_request(self):
        # Value: protects=the flag session_loop depends on actually being set
        # by the handler, since tearing_down cannot serve as the proxy;
        # fails_when=the handler raises before recording, or only sets
        # tearing_down; why_new=the flag is new with the reconnect loop;
        # seam=none; no_claim=real signal delivery
        with self.assertRaises(SystemExit) as ctx:
            pc._on_signal(signal.SIGTERM, None)
        self.assertEqual(ctx.exception.code, 143)
        self.assertTrue(pc._SHUTDOWN_STATE["signalled"])

    def test_no_reconnect_flag_keeps_single_shot_behavior(self):
        # Value: protects=--no-reconnect behaving as the launcher did before,
        # one session and exit; fails_when=the flag is parsed but ignored and
        # the loop runs anyway; why_new=some callers want the old contract;
        # seam=bridge counted; no_claim=none
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "A"},
                                             "c1")) as mint, \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)) as bridge, \
                mock.patch.object(pc.time, "sleep"), \
                mock.patch.object(pc.signal, "signal"):
            rc = pc.main(["--host", "h", "--node", "n", "--vmid", "101",
                          "--no-reconnect"])
        self.assertEqual(rc, 0)
        self.assertEqual(mint.call_count, 1)
        self.assertEqual(bridge.call_count, 1)

    def test_reconnect_is_on_by_default(self):
        # Value: protects=the new behavior being what a plain invocation gets,
        # and --no-reconnect being what it names; fails_when=the flag's default
        # flips, so the feature is silently off (or silently on) for everyone;
        # why_new=main now routes through session_loop unconditionally, so a
        # test that only checks session_loop was called cannot see the default
        # at all; seam=the args object handed to session_loop; no_claim=that
        # session_loop honours the flag (covered above)
        for argv, expected in ((["--vmid", "101"], True),
                               (["--vmid", "101", "--no-reconnect"], False)):
            with mock.patch.object(pc, "session_loop",
                                   return_value=0) as loop, \
                    mock.patch.object(pc.signal, "signal"):
                rc = pc.main(["--host", "h", "--node", "n"] + argv)
            self.assertEqual(rc, 0)
            self.assertEqual(loop.call_count, 1)
            self.assertIs(loop.call_args.args[0].reconnect, expected,
                          f"reconnect default wrong for {argv!r}")

    def test_no_reconnect_means_zero_retries_in_the_loop(self):
        # Value: protects=--no-reconnect actually bounding the loop at zero,
        # which is where the flag is consumed; fails_when=session_loop ignores
        # args.reconnect and always uses the module bound; why_new=the bound is
        # derived inside the loop, so a CLI-level test alone would not catch a
        # dropped read of the flag; seam=mint/bridge counted, sleep mocked;
        # no_claim=none
        args = self._args(reconnect=False)
        with mock.patch.object(pc, "mint",
                               return_value=({"port": "5900", "ticket": "A"},
                                             "c1")) as mint, \
                mock.patch.object(pc, "bridge_and_launch",
                                  return_value=(0, True, 0.0)) as bridge, \
                mock.patch.object(pc.time, "sleep"):
            rc = pc.session_loop(args)
        self.assertEqual(rc, 0)
        self.assertEqual(mint.call_count, 1)
        self.assertEqual(bridge.call_count, 1)


if __name__ == "__main__":
    unittest.main()
