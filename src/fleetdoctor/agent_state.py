"""Crash-consistent state shared by successive workers of the same agent."""

import json
import os
import struct
import zlib
from dataclasses import dataclass, field
from typing import Any

_HEADER = struct.Struct("!QII")


@dataclass
class StateSlot:
    """Commit to the inactive slot so a killed worker leaves a complete predecessor."""

    fd: int
    offset: int
    capacity: int
    _generation: int | None = field(init=False, default=None)

    def _read(self, index: int) -> tuple[int, bytes]:
        start = self.offset + index * (_HEADER.size + self.capacity)
        header = os.pread(self.fd, _HEADER.size, start)
        if len(header) != _HEADER.size:
            return 0, b""
        generation, length, checksum = _HEADER.unpack(header)
        if not generation or not 0 < length <= self.capacity:
            return 0, b""
        data = os.pread(self.fd, length, start + _HEADER.size)
        if len(data) != length or zlib.crc32(data) != checksum:
            return 0, b""
        return generation, data

    def load(self) -> Any:
        generation, data = max(self._read(0), self._read(1))
        self._generation = generation
        return json.loads(data) if data else None

    def save(self, value: Any) -> None:
        data = json.dumps(value, separators=(",", ":"), allow_nan=False).encode()
        if len(data) > self.capacity:
            raise ValueError("agent checkpoint exceeds its capacity")
        if self._generation is None:
            self.load()
        assert self._generation is not None
        generation = self._generation + 1
        start = self.offset + generation % 2 * (_HEADER.size + self.capacity)
        _write_all(self.fd, bytes(_HEADER.size), start)
        _write_all(self.fd, data, start + _HEADER.size)
        _write_all(self.fd, _HEADER.pack(generation, len(data), zlib.crc32(data)), start)
        self._generation = generation


def _write_all(fd: int, data: bytes, offset: int) -> None:
    remaining = memoryview(data)
    while remaining:
        written = os.pwrite(fd, remaining, offset)
        if written == 0:
            raise OSError("short agent checkpoint write")
        remaining = remaining[written:]
        offset += written
