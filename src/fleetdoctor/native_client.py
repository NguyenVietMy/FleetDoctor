"""Descriptor and HTTP requests to the owning Linux controller."""

import array
import errno
import os
import select
import signal
import socket
import struct
import subprocess
from typing import BinaryIO

_NUMBER = struct.Struct("=i")
_HTTP_RESULT = struct.Struct("=ii")
_CHANNEL = "FLEETDOCTOR_PROBE_SOCKET"
_C_LOCALE = b"!LC_ALL=C\0"


def _connect() -> socket.socket:
    channel = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET)
    channel.settimeout(0.25)
    try:
        channel.connect("\0" + os.environ[_CHANNEL])
        pid, uid, _gid = struct.unpack(
            "=iII", channel.getsockopt(socket.SOL_SOCKET, socket.SO_PEERCRED, 12)
        )
        if pid != os.getppid() or uid != os.getuid():
            raise PermissionError("probe socket is not owned by the controller")
    except BaseException:
        channel.close()
        raise
    return channel


def http_request(url: str, token: str, body: bytes | None = None) -> tuple[int, bytes]:
    method = b"@watch" if body is None else b"@upload"
    fields = [method, os.fsencode(url), token.encode()]
    if any(b"\0" in field for field in fields):
        raise ValueError("invalid HTTP request configuration")
    packet = b"\0".join(fields) + b"\0" + (body or b"")
    with _connect() as channel:
        channel.sendall(packet)
        channel.settimeout(1.05 if body is None else 2.05)
        response = channel.recv(_HTTP_RESULT.size + 16385)
    if not _HTTP_RESULT.size <= len(response) <= _HTTP_RESULT.size + 16384:
        raise OSError("invalid controller HTTP response")
    error, status = _HTTP_RESULT.unpack_from(response)
    if error:
        raise OSError("controller HTTP request failed")
    return status, response[_HTTP_RESULT.size :]


class BrokerProcess:
    """The pipe and pidfd operations used by the existing bounded probe readers."""

    stdout: BinaryIO | None = None
    stderr: BinaryIO | None = None

    def __init__(self, argv: list[str], *, c_locale: bool = False) -> None:
        self.args = argv
        self.returncode: int | None = None
        self._pidfd: int | None = None
        self._channel = _connect()
        fds = array.array("i")
        try:
            request = b"\0".join(map(os.fsencode, argv)) + b"\0"
            self._channel.sendall(_C_LOCALE + request if c_locale else request)
            value, control, flags, _ = self._channel.recvmsg(
                _NUMBER.size, socket.CMSG_SPACE(3 * fds.itemsize), socket.MSG_CMSG_CLOEXEC
            )
            for level, kind, data in control:
                if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                    fds.frombytes(data[: len(data) // fds.itemsize * fds.itemsize])
            if len(value) != _NUMBER.size:
                raise OSError("invalid controller spawn response")
            (error,) = _NUMBER.unpack(value)
            if error:
                raise OSError(error, os.strerror(error), argv[0])
            if flags & socket.MSG_CTRUNC or len(fds) != 3:
                raise OSError(errno.EPROTO, "invalid controller pipe descriptors")
            self.stdout = os.fdopen(fds[0], "rb")
            fds[0] = -1
            self.stderr = os.fdopen(fds[1], "rb")
            fds[1] = -1
            self._pidfd = fds[2]
            fds[2] = -1
            self._channel.setblocking(False)
        except BaseException:
            self.close()
            raise
        finally:
            for fd in fds:
                if fd >= 0:
                    os.close(fd)

    def poll(self) -> int | None:
        if self.returncode is None:
            try:
                status = self._channel.recv(_NUMBER.size)
            except BlockingIOError:
                return None
            if len(status) != _NUMBER.size:
                raise OSError("invalid controller exit response")
            (self.returncode,) = _NUMBER.unpack(status)
        return self.returncode

    def wait(self, timeout: float | None = None) -> int:
        if self.returncode is None and not select.select([self._channel], [], [], timeout)[0]:
            raise subprocess.TimeoutExpired(self.args, timeout or 0)
        status = self.poll()
        if status is None:
            raise subprocess.TimeoutExpired(self.args, timeout or 0)
        return status

    def _signal(self, signum: int) -> None:
        if self._pidfd is None:
            return
        try:
            signal.pidfd_send_signal(self._pidfd, signum)
        except ProcessLookupError:
            pass

    def kill(self) -> None:
        self._signal(signal.SIGKILL)

    def terminate(self) -> None:
        self._signal(signal.SIGTERM)

    def close(self) -> None:
        for stream in (self.stdout, self.stderr):
            if stream is not None:
                stream.close()
        if self._pidfd is not None:
            os.close(self._pidfd)
            self._pidfd = None
        self._channel.close()

    def __del__(self) -> None:
        if hasattr(self, "_channel"):
            self.close()


def spawn_probe(
    argv: list[str], *, env: dict[str, str] | None = None
) -> subprocess.Popen[bytes] | BrokerProcess:
    if _CHANNEL in os.environ:
        # The broker supports the parser's locale override without accepting arbitrary
        # environment replacements from a client allowed to run only fixed helpers.
        if env is not None and env != {**os.environ, "LC_ALL": "C"}:
            raise ValueError("native probe environment supports only LC_ALL=C")
        return BrokerProcess(argv, c_locale=env is not None)
    return subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=env)
