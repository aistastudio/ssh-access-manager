"""Loopback mutual TLS tests using only the fixture's disposable identities."""
from contextlib import contextmanager, ExitStack
import importlib.util
from pathlib import Path
import shutil
import socket
import ssl
from tempfile import TemporaryDirectory
import unittest
from unittest.mock import patch


SPEC = importlib.util.spec_from_file_location(
    "coord_tls", Path(__file__).parent / "fixtures/access_transaction/coord_tls.py",
)
tls = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(tls)


class CoordinatorTLS(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = TemporaryDirectory()
        cls.addClassCleanup(temporary.cleanup)
        root = Path(temporary.name)
        cls.credentials = root / "trusted"
        cls.foreign = root / "foreign"
        cls.credentials.mkdir()
        cls.foreign.mkdir()
        with patch.object(tls, "_OWNERS", ("left", "right", "unlisted")):
            tls.issue(cls.credentials)
        tls.issue(cls.foreign)

    @staticmethod
    def echo(owner, channel):
        channel.send({"owner": owner, "request": channel.receive()})

    @contextmanager
    def raw_client(self, port, owner, credentials=None):
        context = ssl.create_default_context(cafile=self.credentials / "ca.pem")
        if owner is not None:
            directory = self.credentials if credentials is None else credentials
            context.load_cert_chain(directory / f"{owner}.pem", directory / f"{owner}.key")
        with socket.create_connection(("127.0.0.1", port), timeout=3) as raw:
            with context.wrap_socket(raw, server_hostname="127.0.0.1") as sock:
                yield sock

    def assert_rejected(self, port, frame, owner, credentials=None):
        try:
            with self.raw_client(port, owner, credentials) as sock:
                sock.sendall(frame)
                self.assertEqual(sock.recv(1), b"")
        except (ssl.SSLError, ConnectionResetError, BrokenPipeError):
            pass

    def test_owner_comes_from_peer_certificate_and_both_clients_can_stay_connected(self):
        with tls.server(self.credentials, self.echo) as port:
            with tls.client(self.credentials, port, "left") as left:
                with tls.client(self.credentials, port, "right") as right:
                    right.send({"owner": "left"})
                    self.assertEqual(right.receive(), {"owner": "right", "request": {"owner": "left"}})
                    left.send({"owner": "right"})
                    self.assertEqual(left.receive(), {"owner": "left", "request": {"owner": "right"}})

    def test_server_rejects_missing_foreign_wrong_purpose_and_unlisted_clients(self):
        dispatched = []

        def capture(owner, channel):
            dispatched.append(owner)
            self.echo(owner, channel)

        with tls.server(self.credentials, capture) as port:
            for name, owner, credentials in (
                ("missing", None, None),
                ("foreign CA, matching subject", "left", self.foreign),
                ("wrong purpose", "server", None),
                ("trusted CA but unlisted leaf", "unlisted", None),
            ):
                with self.subTest(name=name):
                    self.assert_rejected(port, b'{"owner":"left"}\n', owner, credentials)
        self.assertEqual(dispatched, [])

    def test_client_rejects_server_from_foreign_ca(self):
        with tls.server(self.foreign, self.echo) as port:
            with self.assertRaises(ssl.SSLCertVerificationError):
                with tls.client(self.credentials, port, "left"):
                    self.fail("Foreign coordinator reached the client application")

    def test_client_rejects_server_with_valid_chain_and_wrong_pin(self):
        with TemporaryDirectory() as temporary:
            credentials = Path(temporary)
            for name in ("ca.pem", "left.pem", "left.key"):
                shutil.copyfile(self.credentials / name, credentials / name)
            shutil.copyfile(self.credentials / "right.pem", credentials / "server.pem")
            with tls.server(self.credentials, self.echo) as port:
                with self.assertRaisesRegex(ssl.SSLCertVerificationError, "Unexpected coordinator"):
                    with tls.client(credentials, port, "left"):
                        self.fail("Valid chain bypassed the exact coordinator pin")

    def test_malformed_and_oversized_frames_are_closed(self):
        with tls.server(self.credentials, self.echo) as port:
            for name, frame in (
                ("malformed", b"{bad}\n"),
                ("invalid UTF-8", b'{"key":"\xff"}\n'),
                ("lone surrogate", b'{"key":"\\ud800"}\n'),
                ("not an object", b"[]\n"),
                ("duplicate key", b'{"nested":{"owner":"right","owner":"left"}}\n'),
                ("nonfinite", b'{"value":NaN}\n'),
                ("float overflow", b'{"value":1e9999}\n'),
                ("oversize", b'{"value":"' + b"x" * tls.MAX_FRAME + b'"}\n'),
            ):
                with self.subTest(name=name):
                    self.assert_rejected(port, frame, "left")

    def test_exact_frame_limit_and_invalid_local_messages(self):
        def report_size(_, channel):
            payload = channel.receive()["x"]
            channel.send({"length": len(payload)})

        payload = "x" * (tls.MAX_FRAME - len(b'{"x":""}\n'))
        with tls.server(self.credentials, report_size) as port:
            with tls.client(self.credentials, port, "left") as channel:
                with self.assertRaises(tls.FrameError):
                    channel.send({"x": payload + "x"})
                with self.assertRaises(tls.FrameError):
                    channel.send({"1": False, 1: True})
                channel.send({"x": payload})
                self.assertEqual(channel.receive(), {"length": len(payload)})

    def test_multiple_frames_in_one_read(self):
        def echo_two(owner, channel):
            self.echo(owner, channel)
            self.echo(owner, channel)

        with tls.server(self.credentials, echo_two) as port:
            with self.raw_client(port, "left") as sock:
                sock.sendall(b'{"id":1}\n{"id":2}\n')
                with sock.makefile("rb") as stream:
                    self.assertEqual(stream.readline(), b'{"owner":"left","request":{"id":1}}\n')
                    self.assertEqual(stream.readline(), b'{"owner":"left","request":{"id":2}}\n')

    def test_disconnect_and_restart_preserve_service(self):
        with tls.server(self.credentials, self.echo) as port:
            with self.raw_client(port, "left") as sock:
                sock.sendall(b'{"partial":')
            self.assert_serves(port)
        with tls.server(self.credentials, self.echo) as port:
            self.assert_serves(port)

    def test_shutdown_interrupts_idle_channels(self):
        with ExitStack() as stack:
            with tls.server(self.credentials, self.echo) as port:
                channel = stack.enter_context(tls.client(self.credentials, port, "left"))
            with self.assertRaises(tls.ChannelClosed):
                channel.receive()

    def assert_serves(self, port):
        with tls.client(self.credentials, port, "right") as channel:
            channel.send({"valid": True})
            self.assertEqual(channel.receive(), {"owner": "right", "request": {"valid": True}})
