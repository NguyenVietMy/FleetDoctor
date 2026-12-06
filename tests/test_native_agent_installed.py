"""Exercise the installed Linux wheel. Set FLEETDOCTOR_TEST_WHEEL_VENV to its venv."""

import errno
import hashlib
import json
import os
import signal
import subprocess
import sys
import time
from collections.abc import Callable, Iterator
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from threading import Event, Thread
from typing import Any

import pytest

from fleetdoctor.schema import Sample

pytestmark = pytest.mark.skipif(
    sys.platform != "linux" or not os.environ.get("FLEETDOCTOR_TEST_WHEEL_VENV"),
    reason="requires a venv with the Linux agent wheel installed",
)

# Set a deterministic barrier in the fixture interpreter at startup or after a
# source is collected. The production controller and installed package are unchanged.
SITE_CUSTOMIZE = """
import os
import signal
import sys
from pathlib import Path

if b"fleetdoctor.native_worker" in Path("/proc/self/cmdline").read_bytes().split(b"\\0"):
    marker = Path(os.environ["FIXTURE_MARKER"])
    phase = os.environ["FIXTURE_PHASE"]

    def stop_once():
        try:
            with marker.open("x") as opened:
                opened.write(str(os.getpid()))
        except FileExistsError:
            return
        os.kill(os.getpid(), signal.SIGSTOP)

    if phase == "startup":
        stop_once()
    elif phase == "collection" and not marker.exists():
        def profile(frame, event, _argument):
            if (
                event == "return"
                and frame.f_code.co_name == "_send_frame"
                and frame.f_locals["message"].get("result_kind") == "cpu"
                and frame.f_locals["message"]["token"]["sequence"] == 1
            ):
                sys.setprofile(None)
                stop_once()
        sys.setprofile(profile)
"""


def wait_for(predicate: Callable[[], Any], seconds: float = 10) -> Any:
    deadline = time.monotonic() + seconds
    while time.monotonic() < deadline:
        if result := predicate():
            return result
        time.sleep(0.01)
    raise AssertionError(f"timeout after {seconds}s")


def worker_pid(controller: int) -> int:
    children = Path(f"/proc/{controller}/task/{controller}/children").read_text().split()
    for child in children:
        try:
            args = Path(f"/proc/{child}/cmdline").read_bytes()
        except FileNotFoundError:
            continue
        if b"fleetdoctor.native_worker" in args.split(b"\0"):
            return int(child)
    return 0


class NativePeer(ThreadingHTTPServer):
    def __init__(self) -> None:
        super().__init__(("127.0.0.1", 0), PeerHandler)
        self.uploads: list[tuple[Sample, str]] = []
        self.watch_requests = 0
        self.watch_hold = Event()
        self.upload_hold = Event()
        self.fault_reached = Event()
        self.fault: str | None = None
        self.watch_hold.set()
        self.upload_hold.set()


class PeerHandler(BaseHTTPRequestHandler):
    server: NativePeer

    def log_message(self, *_args: Any) -> None:
        pass

    def respond(self, message: Any) -> None:
        payload = json.dumps(message).encode()
        try:
            self.send_response(200)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def do_GET(self) -> None:
        assert self.path == "/prefix/nodes/native-test/fd-watch"
        assert self.headers["Authorization"] == "Bearer fixture-token"
        self.server.watch_requests += 1
        revision = self.server.watch_requests
        if (self.server.fault, revision) in (("watch", 2), ("watch_initial", 1)):
            self.server.fault_reached.set()
            self.server.watch_hold.wait(3)
        self.respond(
            {"node_id": "native-test", "revision": revision, "complete": True, "watches": []}
        )

    def do_POST(self) -> None:
        assert self.path == "/prefix/ingest"
        assert self.headers["Authorization"] == "Bearer fixture-token"
        assert self.headers["X-FleetDoctor-Acknowledgement"] == "checkpoints-v1"
        payload = self.rfile.read(int(self.headers["Content-Length"]))
        sample = Sample.model_validate_json(payload)
        self.server.uploads.append((sample, hashlib.sha256(payload).hexdigest()))
        if self.server.fault == "upload" and len(self.server.uploads) == 1:
            self.server.fault_reached.set()
            self.server.upload_hold.wait(1.7)
        fields = json.loads(payload)
        self.respond(
            {
                "status": "accepted",
                "durable": False,
                "incidents_durable": True,
                "checkpoint_durable": True,
                "identity": {
                    key: fields[key]
                    for key in ("node_id", "boot_id", "agent_session_id", "sequence", "observed_at")
                },
            }
        )


@pytest.fixture
def native_peer() -> Iterator[NativePeer]:
    with NativePeer() as server:
        thread = Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            yield server
        finally:
            server.watch_hold.set()
            server.upload_hold.set()
            server.shutdown()
            thread.join(timeout=3)


@pytest.mark.parametrize("parent_locale", ["fr_FR.UTF-8", None])
def test_installed_native_ping_fallback_uses_c_locale(
    tmp_path: Path, native_peer: NativePeer, parent_locale: str | None
) -> None:
    (tmp_path / "ingest-token").write_text("fixture-token")
    helper = tmp_path / "ping"
    helper.write_text(
        "#!/bin/sh\n"
        'if [ "$1" = "--fixture-inherited" ]; then\n'
        '    printf "%s|%s|%s\\n" "${LC_ALL-unset}" "$LANG" "$PROBE_FIXTURE"\n'
        "    exit 0\n"
        "fi\n"
        'printf "%s|%s|%s\\n" "${LC_ALL-unset}" "$LANG" "$PROBE_FIXTURE" > "$PROBE_ENV_LOG"\n'
        'if [ "${LC_ALL-}" = C ]; then\n'
        '    printf "64 bytes from 127.0.0.1: icmp_seq=1 ttl=64 time=1.25 ms\\n"\n'
        '    printf "3 packets transmitted, 1 received\\n"\n'
        "else\n"
        '    printf "3 paquets transmis, 1 recu\\n"\n'
        "fi\n"
    )
    helper.chmod(0o755)
    # Deny only the ICMP socket so the installed worker reaches the real ping fallback.
    (tmp_path / "sitecustomize.py").write_text(
        """
import json
import os
from pathlib import Path
import socket

if b"fleetdoctor.native_worker" in Path("/proc/self/cmdline").read_bytes().split(b"\\0"):
    from fleetdoctor.native_client import spawn_probe

    with (process := spawn_probe(["ping", "--fixture-inherited"])).stdout as stream:
        inherited = stream.read()
    if process.wait(timeout=1) == 0:
        Path(os.environ["PROBE_INHERITED_LOG"]).write_bytes(inherited)

    env = {**os.environ, "LC_ALL": "C"}
    attempts = (["resolvectl", "--help"], ["true", "--help"], ["ping"] + ["x"] * 48)
    errors = []
    for argv in attempts:
        try:
            spawn_probe(argv, env=env)
        except OSError as exc:
            errors.append(exc.errno)
    Path(os.environ["PROBE_ERRORS_LOG"]).write_text(json.dumps(errors))

    open_socket = socket.socket

    class FixtureSocket(open_socket):
        def __init__(self, family=-1, type=-1, proto=-1, fileno=None):
            if (family, type, proto) == (socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP):
                raise PermissionError("fixture disables the datagram ICMP socket")
            super().__init__(family, type, proto, fileno)

    socket.socket = FixtureSocket
"""
    )
    env = {
        **os.environ,
        "PATH": str(tmp_path),
        "PYTHONPATH": str(tmp_path),
        "LANG": "fr_FR.UTF-8",
        "PROBE_FIXTURE": "preserved",
        "PROBE_ENV_LOG": str(tmp_path / "probe.env"),
        "PROBE_INHERITED_LOG": str(tmp_path / "inherited.env"),
        "PROBE_ERRORS_LOG": str(tmp_path / "spawn-errors.json"),
        "CREDENTIALS_DIRECTORY": str(tmp_path),
        "FLEETDOCTOR_NODE_ID": "native-test",
        "FLEETDOCTOR_COLLECTOR_URL": f"http://127.0.0.1:{native_peer.server_port}/prefix",
        "FLEETDOCTOR_NETWORK_TARGET": "127.0.0.1",
        "FLEETDOCTOR_ALLOW_LOOPBACK_NETWORK_TARGET": "1",
    }
    if parent_locale is None:
        env.pop("LC_ALL", None)
    else:
        env["LC_ALL"] = parent_locale
    cli = Path(os.environ["FLEETDOCTOR_TEST_WHEEL_VENV"]) / "bin/fleetdoctor-agent"
    result = subprocess.run(
        [str(cli), "--once"], env=env, cwd=tmp_path, capture_output=True, timeout=10
    )
    assert result.returncode == 0, result.stderr.decode()
    assert (
        tmp_path / "inherited.env"
    ).read_text() == f"{parent_locale or 'unset'}|fr_FR.UTF-8|preserved\n"
    assert (tmp_path / "probe.env").read_text() == "C|fr_FR.UTF-8|preserved\n"
    assert json.loads((tmp_path / "spawn-errors.json").read_text()) == [
        errno.ENOENT,
        errno.EACCES,
        errno.E2BIG,
    ]
    [(sample, _)] = native_peer.uploads
    assert sample.network is not None
    assert sample.network.probe.status == "available"
    assert sample.network.probe.median_rtt_ms == 1.25


@pytest.mark.parametrize(
    ("overrides", "expected"),
    [
        (
            {},
            "glibc.malloc.arena_max=1:glibc.malloc.tcache_count=2:glibc.malloc.trim_threshold=65536",
        ),
        (
            {"GLIBC_TUNABLES": "glibc.malloc.perturb=0:glibc.malloc.tcache_count=5"},
            "glibc.malloc.perturb=0:glibc.malloc.tcache_count=5:glibc.malloc.arena_max=1"
            ":glibc.malloc.trim_threshold=65536",
        ),
        ({"GLIBC_TUNABLES": ""}, ""),
        (
            {"MALLOC_ARENA_MAX": "3", "MALLOC_TRIM_THRESHOLD_": "131072"},
            "glibc.malloc.tcache_count=2",
        ),
    ],
)
def test_installed_allocator_reaches_controller_and_worker(
    tmp_path: Path, native_peer: NativePeer, overrides: dict[str, str], expected: str
) -> None:
    native_peer.fault = "watch_initial"
    native_peer.watch_hold.clear()
    (tmp_path / "ingest-token").write_text("fixture-token")
    cli = Path(os.environ["FLEETDOCTOR_TEST_WHEEL_VENV"]) / "bin/fleetdoctor-agent"
    env = os.environ.copy()
    for name in (
        "GLIBC_TUNABLES",
        "MALLOC_ARENA_MAX",
        "MALLOC_ARENA_TEST",
        "MALLOC_TRIM_THRESHOLD_",
    ):
        env.pop(name, None)
    env.update(
        overrides,
        CREDENTIALS_DIRECTORY=str(tmp_path),
        FLEETDOCTOR_NODE_ID="native-test",
        FLEETDOCTOR_COLLECTOR_URL=f"http://127.0.0.1:{native_peer.server_port}/prefix",
    )
    with (tmp_path / "agent.log").open("wb") as log:
        agent = subprocess.Popen(
            [str(cli), "--once"], cwd=tmp_path, env=env, stdout=log, stderr=log
        )
        try:
            assert native_peer.fault_reached.wait(8)
            for pid in (agent.pid, wait_for(lambda: worker_pid(agent.pid))):
                raw = Path(f"/proc/{pid}/environ").read_bytes().split(b"\0")
                prefix = b"GLIBC_TUNABLES="
                position = next(i for i, entry in enumerate(raw) if entry.startswith(prefix))
                if raw[position] != prefix + expected.encode():
                    # Older glibc tokenizes the original environment strings in the
                    # procfs address range and keeps the full value for getenv/exec.
                    parts = expected.encode().split(b":")
                    assert raw[position : position + len(parts)] == [prefix + parts[0], *parts[1:]]
                entries = dict(entry.split(b"=", 1) for entry in raw if entry)
                for name, value in overrides.items():
                    if name != "GLIBC_TUNABLES":
                        assert entries[name.encode()] == value.encode()
        finally:
            native_peer.watch_hold.set()
            try:
                exit_code = agent.wait(timeout=6)
            except subprocess.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=4)
                raise
    assert exit_code == 0
    assert len(native_peer.uploads) == 1 and native_peer.uploads[0][0].sequence == 0


@pytest.mark.parametrize(
    ("phase", "signal_name"),
    [
        ("startup", "SIGKILL"),
        ("startup", "SIGSTOP"),
        ("watch", "SIGKILL"),
        ("watch", "SIGSTOP"),
        ("idle", "SIGKILL"),
        ("idle", "SIGSTOP"),
        ("collection", "SIGKILL"),
        ("collection", "SIGSTOP"),
        ("upload", "SIGKILL"),
        ("upload", "SIGSTOP"),
    ],
)
def test_installed_native_worker_recovery(
    tmp_path: Path, native_peer: NativePeer, phase: str, signal_name: str
) -> None:
    fault_signal = getattr(signal, signal_name)
    assert native_peer.watch_requests == 0
    native_peer.fault = phase
    if phase == "watch":
        native_peer.watch_hold.clear()
    if phase == "upload":
        native_peer.upload_hold.clear()
    (tmp_path / "ingest-token").write_text("fixture-token")
    marker = tmp_path / "fixture-worker.pid"
    (tmp_path / "sitecustomize.py").write_text(SITE_CUSTOMIZE)
    cli = Path(os.environ["FLEETDOCTOR_TEST_WHEEL_VENV"]) / "bin/fleetdoctor-agent"
    env = {
        **os.environ,
        "PYTHONPATH": str(tmp_path),
        "FIXTURE_MARKER": str(marker),
        "FIXTURE_PHASE": phase,
        "CREDENTIALS_DIRECTORY": str(tmp_path),
        "FLEETDOCTOR_NODE_ID": "native-test",
        "FLEETDOCTOR_COLLECTOR_URL": f"http://127.0.0.1:{native_peer.server_port}/prefix",
        "FLEETDOCTOR_CPU_PIDS": "",
        "FLEETDOCTOR_IO_MOUNTS": "/",
    }
    with (tmp_path / "agent.log").open("wb") as log:
        agent = subprocess.Popen([str(cli)], cwd=tmp_path, env=env, stdout=log, stderr=log)
        old_worker = replacement = 0
        try:
            if phase in ("startup", "collection"):
                old_worker = wait_for(lambda: marker.read_text() if marker.exists() else None)
                old_worker = int(old_worker)
                assert old_worker == wait_for(lambda: worker_pid(agent.pid))
            elif phase in ("watch", "upload"):
                assert native_peer.fault_reached.wait(8)
                old_worker = wait_for(lambda: worker_pid(agent.pid))
            else:
                wait_for(lambda: native_peer.uploads)
                old_worker = wait_for(lambda: worker_pid(agent.pid))
            os.kill(old_worker, fault_signal)
            replacement = wait_for(
                lambda: pid if (pid := worker_pid(agent.pid)) != old_worker else None
            )
            native_peer.watch_hold.set()
            native_peer.upload_hold.set()
            wait_for(lambda: any(sample.sequence >= 2 for sample, _ in native_peer.uploads), 16)
            assert agent.poll() is None
            assert not Path(f"/proc/{old_worker}").exists()
            samples = {sample.sequence: sample for sample, _ in native_peer.uploads}
            assert set(samples) == {0, 1, 2}
            assert len({sample.agent_session_id for sample in samples.values()}) == 1
            assert samples[2].filesystems[0].total_bytes is not None
            final_cpu, final_fd = samples[2].cpu, samples[2].fd
            assert final_cpu is not None and final_fd is not None
            assert final_fd.configured_pids == 0
            assert final_fd.watch_coverage == "available"
            assert final_fd.selected_identities == len(final_cpu.processes)
            selected = {
                (row.identity.pid, row.identity.starttime_ticks) for row in final_cpu.processes
            }
            observed = {
                (row.identity.pid, row.identity.starttime_ticks) for row in final_fd.observations
            }
            assert observed and observed <= selected
            assert all(
                row.identity.boot_id == samples[2].boot_id
                and not row.configured
                and not row.watched
                for row in final_fd.observations
            )
            if phase == "startup":
                assert "collection_supervisor_starting" in samples[0].filesystems[0].errors
            if phase == "watch":
                assert "collection_watch_interrupted" in samples[1].filesystems[0].errors
                initial_fd, recovery_fd = samples[0].fd, samples[1].fd
                assert initial_fd is not None and recovery_fd is not None
                assert recovery_fd.watch_coverage == "degraded"
                assert recovery_fd.watch_revision == initial_fd.watch_revision
            if phase == "idle":
                assert samples[1].filesystems[0].total_bytes is not None
            if phase == "collection":
                cpu = samples[1].cpu
                assert cpu is not None and cpu.counters is not None
                assert samples[1].filesystems[0].total_bytes is not None
            if phase == "upload":
                initial = [digest for sample, digest in native_peer.uploads if sample.sequence == 0]
                assert len(initial) >= 2 and len(set(initial)) == 1
        finally:
            if agent.poll() is None:
                agent.terminate()
            try:
                assert agent.wait(timeout=4) == 0
            except subprocess.TimeoutExpired:
                agent.kill()
                agent.wait(timeout=4)
                raise
        assert replacement > 0
        assert not Path(f"/proc/{replacement}").exists()
