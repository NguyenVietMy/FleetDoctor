"""Direct DNS A observations using dnspython's codec and bounded DNS sockets."""

from __future__ import annotations

import ipaddress
import socket
import struct
import time
from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from dns.message import QueryMessage

from fleetdoctor.dns import QUERY_LIFETIME
from fleetdoctor.schema import DnsQueryObservation


def _remaining(deadline: float) -> float:
    left = deadline - time.monotonic()
    if left <= 0:
        raise TimeoutError("DNS deadline")
    return left


def _read_exact(sock: socket.socket, size: int, deadline: float) -> bytes:
    result = bytearray()
    while len(result) < size:
        sock.settimeout(_remaining(deadline))
        block = sock.recv(size - len(result))
        if not block:
            raise ValueError("truncated DNS TCP message")
        result.extend(block)
    return bytes(result)


def exchange(query: QueryMessage, nameserver: str, deadline: float, port: int = 53) -> QueryMessage:
    import dns.exception
    import dns.flags
    import dns.message

    address = ipaddress.ip_address(nameserver)
    family = socket.AF_INET if address.version == 4 else socket.AF_INET6
    packet = query.to_wire()
    with socket.socket(family, socket.SOCK_DGRAM) as sock:
        sock.settimeout(_remaining(deadline))
        sock.connect((nameserver, port))
        sock.send(packet)
        while True:
            sock.settimeout(_remaining(deadline))
            incoming = sock.recv(65536)
            try:
                response = dns.message.from_wire(incoming, raise_on_truncation=True)
            except dns.message.Truncated as exc:
                response = exc.message()  # type: ignore[no-untyped-call]
                if (
                    isinstance(response, dns.message.QueryMessage)
                    and response.question == query.question
                    and query.is_response(response)
                ):
                    break
                continue
            except dns.exception.DNSException:
                continue
            if isinstance(response, dns.message.QueryMessage) and query.is_response(response):
                break
    if response.flags & dns.flags.TC == 0:
        return response
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(_remaining(deadline))
        sock.connect((nameserver, port))
        sock.settimeout(_remaining(deadline))
        sock.sendall(struct.pack("!H", len(packet)) + packet)
        (size,) = struct.unpack("!H", _read_exact(sock, 2, deadline))
        response = dns.message.from_wire(_read_exact(sock, size, deadline))
    if (
        not isinstance(response, dns.message.QueryMessage)
        or not query.is_response(response)
        or response.flags & dns.flags.TC
    ):
        raise ValueError("invalid DNS TCP response")
    return response


def direct_query(hostname: str, nameservers: list[str], port: int = 53) -> DnsQueryObservation:
    import dns.exception
    import dns.message
    import dns.rcode

    started = time.monotonic()
    deadline = started + QUERY_LIFETIME
    per_server = QUERY_LIFETIME / max(1, len(nameservers))
    query = dns.message.make_query(hostname, "A")
    rejected = set()
    query_timeout = False
    failed = False
    for nameserver in nameservers:
        try:
            response = exchange(
                query, nameserver, min(deadline, time.monotonic() + per_server), port
            )
            status = response.rcode()
            if status == dns.rcode.NXDOMAIN:
                response.resolve_chaining()
                error = "nxdomain"
            elif status == dns.rcode.NOERROR:
                answer = response.resolve_chaining().answer
                values = sorted({str(item.address) for item in answer})[:8] if answer else []
                if values:
                    return DnsQueryObservation(
                        status="success",
                        hostname=hostname,
                        answers=values,
                        duration_seconds=min(3.0, time.monotonic() - started),
                        selected_server=nameserver,
                        adapter="dnspython",
                    )
                error = "noanswer"
            elif status in (dns.rcode.SERVFAIL, dns.rcode.REFUSED):
                rejected.add(dns.rcode.to_text(status).lower())
                continue
            else:
                failed = True
                continue
        except TimeoutError:
            query_timeout = True
            continue
        except (OSError, ValueError, dns.exception.DNSException):
            failed = True
            continue
        break
    else:
        if query_timeout:
            error = "query_timeout"
        elif rejected and not failed:
            error = "_".join(sorted(rejected))
        else:
            return DnsQueryObservation(
                status="unavailable",
                hostname=hostname,
                error="resolver_operation_unavailable",
                adapter="none",
            )
    return DnsQueryObservation(
        status="failure",
        hostname=hostname,
        duration_seconds=min(3.0, time.monotonic() - started),
        error=error,
        adapter="dnspython",
    )
