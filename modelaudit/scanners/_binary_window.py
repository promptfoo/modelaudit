"""Bounded PE and ELF header reads for complete files and overlapping scan windows."""

import struct
from collections.abc import Iterator
from typing import NamedTuple


class BinaryWindow(NamedTuple):
    data: bytes
    file_size: int
    offset: int = 0
    path: str | None = None
    overlap: int = 0

    def fresh_start(self, pattern: bytes) -> int:
        """First possible start of a match extending beyond the previous chunk."""
        return max(0, self.overlap - len(pattern) + 1)

    def read(self, index: int, size: int) -> bytes:
        """Read relative to the window. Only follow in-file pointers outside a chunk."""
        position = self.offset + index
        if index < 0 or size < 0 or position < 0 or position + size > self.file_size:
            return b""
        if index + size <= len(self.data):
            return self.data[index : index + size]
        if self.path is None:
            return b""
        try:
            with open(self.path, "rb") as file:
                file.seek(position)
                return file.read(size)
        except OSError:
            return b""

    def offsets(self, signature: bytes, start: int = 0) -> Iterator[int]:
        """Yield non-overlapping matches without retaining a list of candidate offsets."""
        if not signature:
            raise ValueError("Empty executable signature")
        while (index := self.data.find(signature, start)) != -1:
            yield index
            start = index + len(signature)

    def has_pe(self, index: int, *, max_pointer: int | None = None) -> bool:
        """Validate the DOS e_lfanew pointer relative to the MZ signature."""
        # MZ pairs can be very dense. Decode the pointer in place unless it
        # crosses the end of the window, and reject impossible targets early.
        if index >= 0 and index + 0x40 <= len(self.data):
            (offset,) = struct.unpack_from("<I", self.data, index + 0x3C)
        else:
            pointer = self.read(index + 0x3C, 4)
            if len(pointer) != 4:
                return False
            offset = int.from_bytes(pointer, "little")
        if not 0x40 <= offset <= self.file_size - self.offset - index - 4:
            return False
        if max_pointer is not None and offset > max_pointer:
            return False
        return self.read(index + offset, 4) == b"PE\x00\x00"

    def elf_machine(self, index: int) -> int | None:
        """Return the machine of a valid ELF executable or shared object."""
        header = self.read(index, 24)
        if len(header) != 24 or not header.startswith(b"\x7fELF"):
            return None
        if header[4] not in (1, 2) or header[5] not in (1, 2) or header[6] != 1:
            return None
        kind, machine, version = struct.unpack_from("<HHI" if header[5] == 1 else ">HHI", header, 16)
        return int(machine) if kind in (2, 3) and machine and version == 1 else None
