"""Run supported Linux network probes directly in the killable Python worker."""

import errno
import os
import select
import socket
import struct
import time

from fleetdoctor import network
from fleetdoctor.schema import NetworkProbeObservation

_original_ping = network._ping
_original_route = network._route
_NETLINK_DENIED = {errno.EAFNOSUPPORT, errno.EACCES, errno.EPERM}


def netlink_route(target: str, timeout: float) -> tuple[str | None, int | None, str | None]:
    deadline = time.monotonic() + timeout
    seq = int.from_bytes(os.urandom(4), "little")
    try:
        sock = socket.socket(socket.AF_NETLINK, socket.SOCK_RAW, socket.NETLINK_ROUTE)
    except OSError as exc:
        if exc.errno in _NETLINK_DENIED:
            return None, None, "route_netlink_denied"
        return _original_route(target, timeout)
    with sock:
        request = (
            struct.pack("=IHHII", 36, 26, 1, seq, 0)
            + struct.pack("=BBBBBBBBI", socket.AF_INET, 32, 0, 0, 0, 0, 0, 0, 0)
            + struct.pack("=HH", 8, 1)
            + socket.inet_aton(target)
        )
        try:
            sock.bind((0, 0))
            sock.settimeout(max(0.001, deadline - time.monotonic()))
            sock.sendto(request, (0, 0))
            response, _ancillary, flags, peer = sock.recvmsg(8192)
        except OSError as exc:
            if exc.errno in _NETLINK_DENIED:
                return None, None, "route_netlink_denied"
            return None, None, "route_command_failed"
    if flags & socket.MSG_TRUNC or peer != (0, 0) or len(response) < 16:
        return None, None, "route_malformed"
    size, kind, _flags, response_seq, _nlpid = struct.unpack_from("=IHHII", response)
    if response_seq == seq and kind == 2 and 20 <= size <= len(response):
        (error,) = struct.unpack_from("=i", response, 16)
        if -error in _NETLINK_DENIED:
            return None, None, "route_netlink_denied"
    if response_seq != seq or size > len(response) or kind != 24 or size < 28:
        return None, None, "route_command_failed"
    offset = 28
    while offset + 4 <= size:
        length, attr = struct.unpack_from("=HH", response, offset)
        if length < 4 or offset + length > size:
            return None, None, "route_malformed"
        if attr == 4 and length == 8:
            (ifindex,) = struct.unpack_from("=I", response, offset + 4)
            try:
                name = socket.if_indextoname(ifindex)
            except OSError:
                return None, None, "route_ifindex_unavailable"
            return name, ifindex, None
        offset += (length + 3) & ~3
    return None, None, "route_interface_missing"


def datagram_ping(target: str, timeout: float) -> NetworkProbeObservation:
    started = time.monotonic()
    deadline = min(started + timeout, started + 1.4)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM, socket.IPPROTO_ICMP)
    except OSError:
        return _original_ping(target, timeout)
    started_at: dict[int, float] = {}
    replies: dict[int, float] = {}
    payload = os.urandom(56)
    with sock:
        try:
            sock.setblocking(False)
            sock.connect((target, 0))
            while len(replies) < 3:
                now = time.monotonic()
                if now >= deadline:
                    break
                sequence = len(started_at) + 1
                next_send = started + (sequence - 1) * 0.2
                if sequence <= 3 and next_send <= now:
                    started_at[sequence] = now
                    sock.send(struct.pack("!BBHHH", 8, 0, 0, 0, sequence) + payload)
                    continue
                until = min(deadline, next_send) if sequence <= 3 else deadline
                if not select.select([sock], [], [], max(0, until - now))[0]:
                    continue
                raw = sock.recv(128)
                sampled = time.monotonic()
                if len(raw) != 8 + len(payload) or raw[8:] != payload:
                    continue
                msg, code, _sum, identifier, index = struct.unpack_from("!BBHHH", raw)
                if (
                    msg != 0
                    or code != 0
                    or identifier != sock.getsockname()[1]
                    or index not in started_at
                ):
                    continue
                if index in replies:
                    return NetworkProbeObservation.unavailable(target, "ping_duplicate_reply")
                replies[index] = (sampled - started_at[index]) * 1000
        except OSError:
            remaining = deadline - time.monotonic()
            if remaining >= 0.4:
                return _original_ping(target, remaining)
            return NetworkProbeObservation.unavailable(target, "ping_socket_unavailable")
    if len(started_at) != 3:
        return NetworkProbeObservation.unavailable(target, "ping_timeout")
    rtts = sorted(replies.values())
    received = len(rtts)
    median = (rtts[0] + rtts[1]) / 2 if received == 2 else rtts[received // 2] if received else None
    return NetworkProbeObservation(
        status="available",
        target=target,
        sent=3,
        received=received,
        lost=3 - received,
        loss_ratio=(3 - received) / 3,
        successful_sequences=sorted(replies),
        successful_rtts_ms=rtts,
        median_rtt_ms=median,
        route_error="route_pending",
        errors=[],
    )
