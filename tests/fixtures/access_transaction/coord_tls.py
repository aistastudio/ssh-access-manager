"""Pinned mutual TLS for the disposable, loopback-only coordinator fixture."""
from contextlib import contextmanager
import json
import math
from pathlib import Path
import socket
import ssl
import subprocess
from tempfile import TemporaryDirectory
from threading import Event, Lock, Thread
import time


_HOST = "127.0.0.1"
_OWNERS = ("left", "right")
_TIMEOUT = 30
_MAX_CONNECTIONS = 16
MAX_FRAME = 64 * 1024

_CERT_CONFIG = """\
[req]
distinguished_name = subject
[subject]
[ca]
basicConstraints = critical,CA:TRUE,pathlen:0
keyUsage = critical,keyCertSign,cRLSign
subjectKeyIdentifier = hash
[server]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = serverAuth
subjectAltName = IP:127.0.0.1
authorityKeyIdentifier = keyid:always
[client]
basicConstraints = critical,CA:FALSE
keyUsage = critical,digitalSignature
extendedKeyUsage = clientAuth
authorityKeyIdentifier = keyid:always
"""


def _openssl(directory, *args):
    subprocess.run(
        ["openssl", *args], cwd=directory, check=True, timeout=_TIMEOUT,
        stdout=subprocess.PIPE, stderr=subprocess.PIPE,
    )


def issue(directory: Path):
    """Create one disposable CA and three leaf identities in an empty directory."""
    if any(directory.iterdir()):
        raise ValueError("TLS fixture directory must be empty")
    identities = ("server", *_OWNERS)
    with TemporaryDirectory(dir=directory) as staging:
        work = Path(staging)
        (work / "cert.cnf").write_text(_CERT_CONFIG, encoding="ascii")
        key_options = ("-newkey", "rsa:2048", "-nodes")
        _openssl(
            work, "req", "-new", "-x509", *key_options, "-config", "cert.cnf",
            "-extensions", "ca", "-subj", "/CN=access lab CA", "-days", "1",
            "-keyout", "ca.key", "-out", "ca.pem",
        )
        for serial, name in enumerate(identities, start=1):
            _openssl(
                work, "req", "-new", *key_options, "-config", "cert.cnf",
                "-subj", f"/CN=access lab {name}", "-keyout", f"{name}.key",
                "-out", "leaf.csr",
            )
            _openssl(
                work, "x509", "-req", "-in", "leaf.csr", "-CA", "ca.pem", "-CAkey",
                "ca.key", "-set_serial", str(serial), "-days", "1", "-extfile",
                "cert.cnf", "-extensions", "server" if name == "server" else "client",
                "-out", f"{name}.pem",
            )
            (work / f"{name}.key").chmod(0o600)
        (work / "ca.pem").rename(directory / "ca.pem")
        for name in identities:
            for suffix in ("key", "pem"):
                filename = f"{name}.{suffix}"
                (work / filename).rename(directory / filename)


def _context(directory, protocol, name):
    context = ssl.SSLContext(protocol)
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    context.verify_mode = ssl.CERT_REQUIRED
    context.load_verify_locations(cafile=directory / "ca.pem")
    context.load_cert_chain(directory / f"{name}.pem", directory / f"{name}.key")
    return context


def _certificate(directory, name):
    pem = (directory / f"{name}.pem").read_text(encoding="ascii")
    return ssl.PEM_cert_to_DER_cert(pem)


class FrameError(ValueError):
    """A message could not be represented as a valid JSON frame."""


class ChannelClosed(ConnectionError):
    """The peer disconnected or the channel reached its I/O deadline."""


def _object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise FrameError("Duplicate JSON key")
        result[key] = value
    return result


def _invalid_constant(_):
    raise FrameError("Invalid JSON number")


def _finite_float(value):
    result = float(value)
    if not math.isfinite(result):
        raise FrameError("Invalid JSON number")
    return result


def decode_frame(raw):
    value = json.loads(
        raw.decode("utf-8"), object_pairs_hook=_object, parse_constant=_invalid_constant,
        parse_float=_finite_float,
    )
    if not isinstance(value, dict):
        raise FrameError("Expected a JSON object")
    # Escaped Unicode may decode to a lone surrogate even when the frame is UTF-8.
    if b"\\u" in raw:
        json.dumps(value, ensure_ascii=False).encode("utf-8")
    return value


class Channel:
    """Exchange UTF-8 JSON objects, one newline-terminated frame at a time."""

    def __init__(self, sock):
        self._sock = sock
        self._buffer = bytearray()

    def send(self, value: dict):
        if not isinstance(value, dict):
            raise FrameError("Expected a JSON object")
        try:
            frame = json.dumps(value, allow_nan=False, ensure_ascii=False, separators=(",", ":"))
            data = frame.encode("utf-8") + b"\n"
        except (ValueError, TypeError, RecursionError) as error:
            raise FrameError("Invalid JSON object") from error
        if len(data) > MAX_FRAME:
            raise FrameError("Oversized JSON frame")
        # JSON encoding can coerce non-string keys into duplicate object names.
        decode_frame(data[:-1])
        try:
            self._sock.settimeout(_TIMEOUT)
            self._sock.sendall(data)
        except OSError as error:
            self._sock.close()
            raise ChannelClosed("TLS send failed") from error

    def receive(self) -> dict:
        try:
            return decode_frame(self._read_frame())
        except (ChannelClosed, FrameError):
            self._sock.close()
            raise
        except OSError as error:
            self._sock.close()
            raise ChannelClosed("TLS receive failed") from error
        except (ValueError, RecursionError) as error:
            self._sock.close()
            raise FrameError("Invalid JSON frame") from error

    def _read_frame(self):
        deadline = time.monotonic() + _TIMEOUT
        while True:
            end = self._buffer.find(b"\n")
            if end >= 0:
                frame = self._buffer[:end]
                del self._buffer[:end + 1]
                return frame
            if len(self._buffer) >= MAX_FRAME:
                raise FrameError("Oversized JSON frame")
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise ChannelClosed("TLS receive expired")
            self._sock.settimeout(remaining)
            more = self._sock.recv(min(4096, MAX_FRAME - len(self._buffer)))
            if not more:
                if self._buffer:
                    raise FrameError("Truncated JSON frame")
                raise ChannelClosed("TLS peer disconnected")
            self._buffer.extend(more)


@contextmanager
def server(directory: Path, handle):
    """Listen on an ephemeral loopback port and dispatch only pinned clients."""
    context = _context(directory, ssl.PROTOCOL_TLS_SERVER, "server")
    owners = {_certificate(directory, owner): owner for owner in _OWNERS}
    if len(owners) != len(_OWNERS):
        raise ValueError("Client pins must be distinct")
    stopping = Event()
    lock = Lock()
    connections = set()
    workers = []
    failures = []

    def serve_connection(sock):
        try:
            with sock:
                try:
                    sock.do_handshake()
                    owner = owners.get(sock.getpeercert(binary_form=True))
                except OSError:
                    return
                if owner is not None:
                    handle(owner, Channel(sock))
        except (FrameError, ChannelClosed):
            pass
        except Exception as error:
            with lock:
                failures.append(error)
        finally:
            with lock:
                connections.remove(sock)

    def accept_connections(listener):
        try:
            while not stopping.is_set():
                try:
                    raw, _ = listener.accept()
                except socket.timeout:
                    continue
                with raw:
                    workers[:] = [worker for worker in workers if worker.is_alive()]
                    if stopping.is_set() or len(workers) >= _MAX_CONNECTIONS:
                        continue
                    raw.settimeout(_TIMEOUT)
                    sock = context.wrap_socket(raw, server_side=True, do_handshake_on_connect=False)
                    worker = Thread(target=serve_connection, args=(sock,), daemon=True)
                    with lock:
                        connections.add(sock)
                    workers.append(worker)
                    worker.start()
        except Exception as error:
            with lock:
                failures.append(error)

    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as listener:
        listener.bind((_HOST, 0))
        listener.listen(_MAX_CONNECTIONS)
        listener.settimeout(0.1)
        acceptor = Thread(target=accept_connections, args=(listener,), daemon=True)
        acceptor.start()
        try:
            yield listener.getsockname()[1]
        finally:
            stopping.set()
            acceptor.join()
            with lock:
                for sock in connections:
                    try:
                        sock.shutdown(socket.SHUT_RDWR)
                    except OSError:
                        pass
            deadline = time.monotonic() + _TIMEOUT
            for worker in workers:
                worker.join(max(0, deadline - time.monotonic()))
            if any(worker.is_alive() for worker in workers):
                raise RuntimeError("Coordinator transport handler did not stop")
    if failures:
        raise RuntimeError("Coordinator transport handler failed") from failures[0]


@contextmanager
def client(directory: Path, port: int, owner: str):
    """Connect to the pinned coordinator with the requested fixture identity."""
    if owner not in _OWNERS:
        raise ValueError("Unknown fixture client")
    context = _context(directory, ssl.PROTOCOL_TLS_CLIENT, owner)
    peer = _certificate(directory, "server")
    with socket.create_connection((_HOST, port), timeout=_TIMEOUT) as raw:
        with context.wrap_socket(raw, server_hostname=_HOST) as sock:
            if sock.getpeercert(binary_form=True) != peer:
                raise ssl.SSLCertVerificationError("Unexpected coordinator certificate")
            yield Channel(sock)
