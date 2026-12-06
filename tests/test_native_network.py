import errno
import os
import socket
import struct
import time
from unittest.mock import MagicMock

import dns.flags
import dns.message
import dns.rrset
import pytest

from fleetdoctor import lean_dns, linux_network


@pytest.mark.parametrize("denial", [errno.EAFNOSUPPORT, errno.EACCES, errno.EPERM])
@pytest.mark.parametrize("phase", ["open", "bind", "sendto", "recvmsg", "kernel"])
def test_native_route_permission_denial(
    monkeypatch: pytest.MonkeyPatch, denial: int, phase: str
) -> None:
    route = MagicMock()
    route.__enter__.return_value = route
    reply = struct.pack("=IHHIIi", 20, 2, 0, 1, 0, -denial)
    route.recvmsg.return_value = reply, [], 0, (0, 0)
    make_socket = MagicMock(return_value=route)
    if phase == "open":
        make_socket.side_effect = OSError(denial, "denied")
    elif phase != "kernel":
        getattr(route, phase).side_effect = OSError(denial, "denied")
    monkeypatch.setattr(socket, "socket", make_socket)
    monkeypatch.setattr(socket, "AF_NETLINK", 16, raising=False)
    monkeypatch.setattr(socket, "NETLINK_ROUTE", 0, raising=False)
    monkeypatch.setattr(os, "urandom", lambda _: b"\x01\x00\x00\x00")
    assert linux_network.netlink_route("192.0.2.1", 0.1) == (None, None, "route_netlink_denied")


def test_native_route_unreachable_is_not_permission_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    route = MagicMock()
    route.__enter__.return_value = route
    route.sendto.side_effect = OSError(errno.ENETUNREACH, "unreachable")
    monkeypatch.setattr(socket, "socket", lambda *_: route)
    monkeypatch.setattr(socket, "AF_NETLINK", 16, raising=False)
    monkeypatch.setattr(socket, "NETLINK_ROUTE", 0, raising=False)
    assert linux_network.netlink_route("192.0.2.1", 0.1) == (None, None, "route_command_failed")


def dns_answer(query: dns.message.QueryMessage) -> dns.message.Message:
    answer = dns.message.make_response(query)
    answer.answer.append(dns.rrset.from_text(query.question[0].name, 5, "IN", "A", "192.0.2.1"))
    return answer


def mock_dns_sockets(
    monkeypatch: pytest.MonkeyPatch, packets: list[bytes]
) -> tuple[MagicMock, MagicMock]:
    udp, tcp = MagicMock(), MagicMock()
    udp.__enter__.return_value = udp
    tcp.__enter__.return_value = tcp
    udp.recv.side_effect = packets
    factory = MagicMock(side_effect=lambda _family, kind: udp if kind == socket.SOCK_DGRAM else tcp)
    monkeypatch.setattr(socket, "socket", factory)
    return factory, tcp


@pytest.mark.parametrize("inside_rr", [False, True])
def test_dns_tcp_fallback_validates_truncated_query_identity(
    monkeypatch: pytest.MonkeyPatch, inside_rr: bool
) -> None:
    query = dns.message.make_query("example.test.", "A", id=1)
    response = dns_answer(query)
    answer = response.to_wire()
    response.flags |= dns.flags.TC
    truncated = response.to_wire()
    wrong_id = dns_answer(dns.message.make_query("example.test.", "A", id=2))
    wrong_question = dns_answer(dns.message.make_query("other.test.", "A", id=1))
    packets = [b"malformed"]
    for wrong in (wrong_id, wrong_question):
        wrong.flags |= dns.flags.TC
        packets.append(wrong.to_wire()[:-1])
    packets.append(truncated[:-1] if inside_rr else truncated)
    factory, tcp = mock_dns_sockets(monkeypatch, packets)
    tcp.recv.side_effect = [struct.pack("!H", len(answer)), answer[:6], answer[6:]]
    assert lean_dns.exchange(query, "192.0.2.2", time.monotonic() + 0.2) == dns.message.from_wire(
        answer
    )
    assert [args[1] for args, _ in factory.call_args_list] == [
        socket.SOCK_DGRAM,
        socket.SOCK_STREAM,
    ]
    sent = query.to_wire()
    tcp.sendall.assert_called_once_with(struct.pack("!H", len(sent)) + sent)


def test_dns_failed_or_mismatched_udp_does_not_open_tcp(monkeypatch: pytest.MonkeyPatch) -> None:
    query = dns.message.make_query("example.test.", "A", id=1)
    answer = dns_answer(query)
    wrong = dns_answer(dns.message.make_query("other.test.", "A", id=1))
    wrong.flags |= dns.flags.TC
    factory, _ = mock_dns_sockets(
        monkeypatch, [b"malformed", wrong.to_wire()[:-1], answer.to_wire()]
    )
    assert lean_dns.exchange(query, "192.0.2.2", time.monotonic() + 0.2) == answer
    assert factory.call_count == 1


def test_dns_tcp_uses_remaining_udp_deadline(monkeypatch: pytest.MonkeyPatch) -> None:
    query = dns.message.make_query("example.test.", "A", id=1)
    response = dns_answer(query)
    response.flags |= dns.flags.TC
    _, tcp = mock_dns_sockets(monkeypatch, [response.to_wire()[:-1]])
    # UDP connect/receive, TCP connect/send, one byte of length, then deadline.
    monkeypatch.setattr(time, "monotonic", MagicMock(side_effect=[1, 2, 3, 4, 5, 6]))
    tcp.recv.return_value = b"\x00"
    with pytest.raises(TimeoutError, match="DNS deadline"):
        lean_dns.exchange(query, "192.0.2.2", 6)
    assert tcp.recv.call_count == 1
