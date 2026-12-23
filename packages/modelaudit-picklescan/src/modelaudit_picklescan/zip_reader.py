"""ZIP name and decoder constraints shared by Picklescan and ModelAudit."""

from __future__ import annotations

import os
import re
import struct
import weakref
import zipfile
import zlib
from typing import IO, Any, cast

_EMPTY_DEFLATE = (b"\x03\x00", b"\x01\x00\x00\xff\xff")
_ZIP_LABEL_ACCENTS = str.maketrans(
    "ÀÁÂÃÄÅÇÈÉÊËÌÍÎÏÑÒÓÔÕÖÙÚÛÜÝàáâãäåçèéêëìíîïñòóôõöùúûüýÿ", "AAAAAACEEEEIIIINOOOOOUUUUYaaaaaaceeeeiiiinooooouuuuyy"
)


def equivalent_name(original: str, decoded: str) -> bool:
    """Allow accent restoration in text labels, never a change of path or file type."""
    if original == decoded:
        return True
    parent, slash, name = original.rpartition("/")
    new_parent, new_slash, new_name = decoded.rpartition("/")
    if slash != new_slash or parent != new_parent or not name.endswith(".txt") or not new_name.endswith(".txt"):
        return False
    stem, local = name[:-4], new_name[:-4]
    if len(stem) > 255 or len(local) > 255:
        return False
    # A cold unicodedata import could execute a helper on the model search
    # path. Permit only bounded Latin-1 accents and combining diacritics.
    if not stem.isascii() or not stem or not all(c.isalnum() or c in "-_ ." for c in stem):
        return False
    if stem.lower() in {"requirements", "constraints", "vocab", "merges"}:
        return False
    plain = local.translate(_ZIP_LABEL_ACCENTS)
    plain = re.sub(r"(?<=[a-zA-Z])[\u0300-\u036f]+", "", plain)
    return plain.isascii() and plain.lower() == stem.lower()


def valid_member_name(entry: zipfile.ZipInfo) -> bool:
    """Validate the parsed name and reject directories with payloads."""
    name = entry.filename
    if not name or (name.endswith("/") and entry.file_size):
        return False
    if equivalent_name(entry.orig_filename, name):
        return True
    # ZipInfo normalizes Windows separators. Scan these files under their
    # parsed names, but require both spellings to match for tensor trust.
    return os.sep == "\\" and not name.endswith("/") and entry.orig_filename.replace(os.sep, "/") == name


def has_name_collision(entries: list[zipfile.ZipInfo]) -> bool:
    """Check both spellings of an alias without rejecting unrelated duplicates."""
    aliases = {
        name for item in entries if item.orig_filename != item.filename for name in (item.orig_filename, item.filename)
    }
    if aliases:
        used: set[str] = set()
        for item in entries:
            touched = {item.orig_filename, item.filename} & aliases
            if used & touched:
                return True
            used.update(touched)
    return False


def zip64_extra_field(extra: bytes) -> bytes | None:
    offset = 0
    while offset + 4 <= len(extra):
        tag, length = struct.unpack_from("<HH", extra, offset)
        offset += 4
        if offset + length > len(extra):
            raise zipfile.BadZipFile("Incomplete ZIP extra field")
        if tag == 1:
            return extra[offset : offset + length]
        offset += length
    return None


def local_sizes(header: bytes, extra: bytes) -> tuple[int, int, bool]:
    """Return compressed size, expanded size and whether either required ZIP64."""
    compressed, expanded = struct.unpack_from("<II", header, 18)
    local_wide = 0xFFFFFFFF in (compressed, expanded)
    if local_wide:
        data = zip64_extra_field(extra)
        required = 8 * ((expanded == 0xFFFFFFFF) + (compressed == 0xFFFFFFFF))
        if data is None or len(data) < required:
            raise zipfile.BadZipFile("Incomplete ZIP64 local sizes")
        # ZIP64 stores only the missing sizes, in reverse order to the header.
        if expanded == 0xFFFFFFFF:
            expanded = struct.unpack_from("<Q", data)[0]
        if compressed == 0xFFFFFFFF:
            compressed = struct.unpack_from("<Q", data, required - 8)[0]
    return compressed, expanded, local_wide


def local_descriptor_widths(
    header: bytes, extra: bytes, expected: tuple[int, int, int], *, wide: bool
) -> tuple[bool, ...]:
    """Validate local sizes and CRC, then return the allowed descriptor widths."""
    streamed = bool(header[6] & 8)
    crc = struct.unpack_from("<I", header, 14)[0]
    compressed, expanded, local_wide = local_sizes(header, extra)
    if any(
        local != central and not (streamed and local == 0)
        for local, central in zip((crc, compressed, expanded), expected, strict=True)
    ):
        raise zipfile.BadZipFile("Conflicting ZIP local sizes or CRC")
    if not streamed:
        return ()
    if wide or local_wide:
        return (True,)
    # A partial ZIP64 marker in a streamed PyTorch header admits either width.
    return (False, True) if zip64_extra_field(extra) is not None else (False,)


def descriptor_ends(data: bytes, offset: int, expected: tuple[int, int, int], *, wide: bool) -> set[int]:
    """Return every matching end for the size width selected by the caller."""
    fmt = "<IQQ" if wide else "<III"
    length = struct.calcsize(fmt)
    # A CRC can equal the optional signature. Check both interpretations.
    starts = (0, 4) if data.startswith(b"PK\x07\x08") else (0,)
    return {
        offset + start + length
        for start in starts
        if start + length <= len(data) and struct.unpack_from(fmt, data, start) == expected
    }


class _BoundedDeflate:
    """Enforce output limits before ZipExtFile discards bytes past file_size."""

    def __init__(self, inflater: Any, entry: zipfile.ZipInfo, limit: int | None, member: IO[bytes]):
        self._member = weakref.ref(member)
        self._inflater = inflater
        self._compressed = entry.compress_size
        self._remaining = entry.file_size
        self._allowance = min(limit, entry.file_size) if limit is not None else entry.file_size

    @property
    def unconsumed_tail(self) -> bytes:
        return cast(bytes, self._inflater.unconsumed_tail)

    @property
    def eof(self) -> bool:
        return bool(self._inflater.eof)

    def decompress(self, data: bytes, max_length: int) -> bytes:
        # For zlib, max_length=0 would be unlimited. Verify a canonical
        # empty block before advancing to EOF with a positive bound.
        if not self._remaining and len(data) == self._compressed and len(data) <= 4096:
            if self._inflater.decompress(data, 1) or not self.eof or self._inflater.unused_data:
                raise zipfile.BadZipFile("Invalid empty DEFLATE stream")
            return b""
        bound = min(max_length, self._allowance)
        if bound <= 0:
            raise zipfile.BadZipFile("ZIP decompression allowance exhausted")
        # The last empty block can lie just past ZipExtFile's input
        # boundary. Include a bounded compressed tail *before* consuming
        # the last allowance, so zlib can validate EOF without extra output.
        tail_size = self._compressed - len(data)
        if bound == self._remaining and 0 < tail_size <= 64 * 1024:
            member = self._member()
            if member is None or getattr(member, "_compress_left", None) != tail_size:
                raise zipfile.BadZipFile("Inconsistent ZIP DEFLATE input length")
            data += cast(Any, member)._read2(tail_size)
        output: bytes = self._inflater.decompress(data, bound)
        self._compressed -= len(data) - len(self.unconsumed_tail)
        self._remaining -= len(output)
        self._allowance -= len(output)
        if (self.eof and (self._remaining or self._compressed or self._inflater.unused_data)) or (
            not self._inflater.eof and self._remaining == 0
        ):
            raise zipfile.BadZipFile("ZIP DEFLATE length does not match directory")
        return output

    def flush(self) -> bytes:
        # ZipExtFile also flushes when input runs out. An incomplete stream
        # cannot prove its declared size, and zlib.flush has no output cap.
        if self.eof:
            return b""
        if self._remaining and not self._allowance:
            # Prefix-only readers may use up their exact output quota while
            # zlib retains buffered output. Do not flush it or advertise EOF.
            # read_probe may replenish the quota. A full read must still
            # reach inflater EOF with the exact length and CRC.
            member = self._member()
            if member is None:
                raise zipfile.BadZipFile("Closed DEFLATE member")
            cast(Any, member)._eof = False
            return b""
        # A final length/distance pair may still have output buffered in
        # zlib even when unconsumed_tail is empty. Drain it under the cap.
        tail = self.decompress(b"", 32 * 1024)
        if not self._inflater.eof:
            raise zipfile.BadZipFile("Truncated ZIP DEFLATE stream")
        return tail


def open_member(archive: zipfile.ZipFile, entry: zipfile.ZipInfo, limit: int | None = None) -> IO[bytes]:
    """Open by verified identity. Bound physical DEFLATE output even on prefix reads."""
    if entry.compress_type == zipfile.ZIP_STORED:
        if entry.compress_size != entry.file_size:
            raise zipfile.BadZipFile("Stored ZIP member size does not match directory")
        return archive.open(entry, "r")
    if entry.compress_type != zipfile.ZIP_DEFLATED:
        raise zipfile.BadZipFile("Unsupported ZIP compression method")
    member = archive.open(entry, "r")
    try:
        # ZipExtFile exposes no public inflater hook. Fail closed if the
        # expected hook is unavailable. Rewinding would reset the inflater.
        inflater = getattr(member, "_decompressor", None)
        if inflater is None or not hasattr(member, "_seekable"):
            raise zipfile.BadZipFile("Cannot bound ZIP DEFLATE output")
        cast(Any, member)._decompressor = _BoundedDeflate(inflater, entry, limit, member)
        cast(Any, member)._seekable = False
        return member
    except BaseException:
        member.close()
        raise


def at_deflate_end(member: IO[bytes]) -> bool:
    """Verify EOF of a forward-only member without consuming an unknown stream."""
    inflater = getattr(member, "_decompressor", None) if isinstance(member, zipfile.ZipExtFile) else None
    return isinstance(inflater, _BoundedDeflate) and inflater.eof and not member.read(1)


def valid_empty_deflate(stream: IO[bytes], size: int) -> bool:
    """Validate bounded multi-block encodings with at most one output byte."""
    if not 0 < size <= 4096:
        return False
    data = stream.read(size)
    if len(data) != size:
        return False
    if data in _EMPTY_DEFLATE:
        return True
    try:
        reader = zlib.decompressobj(-zlib.MAX_WBITS)
        return not reader.decompress(data, 1) and reader.eof and not reader.unused_data
    except zlib.error:
        return False


def read_probe(member: IO[bytes], size: int) -> bytes:
    """Do not prefetch uncharged output during the first read of a multi-pass probe."""
    inflater = getattr(member, "_decompressor", None)
    if not isinstance(inflater, _BoundedDeflate):
        return member.read(size)
    reserved = max(0, inflater._allowance - size)
    inflater._allowance -= reserved
    try:
        return member.read(size)
    finally:
        inflater._allowance += reserved
