"""Minimal PEM/DER helpers that use only the Python standard library."""

from __future__ import annotations

import base64
import re
from typing import Iterator

PEM_BLOCK = re.compile(
    r"-----BEGIN ([A-Z0-9 ]+)-----\s+([A-Za-z0-9+/=\s]+)-----END \1-----",
    re.MULTILINE,
)


def iter_pem_blocks(text: str) -> Iterator[tuple[str, bytes]]:
    """Yield (label, der_bytes) for each PEM block in text."""
    for match in PEM_BLOCK.finditer(text):
        label = match.group(1).strip()
        body = re.sub(r"\s+", "", match.group(2))
        try:
            der = base64.b64decode(body, validate=False)
        except Exception:
            continue
        if der:
            yield label, der


def decode_oid(data: bytes) -> str:
    """Decode a DER object identifier payload into dotted notation."""
    if not data:
        return ""
    first = data[0]
    parts = [str(first // 40), str(first % 40)]
    value = 0
    for byte in data[1:]:
        value = (value << 7) | (byte & 0x7F)
        if byte & 0x80 == 0:
            parts.append(str(value))
            value = 0
    return ".".join(parts)


def _read_length(data: bytes, offset: int) -> tuple[int, int]:
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first & 0x80 == 0:
        return first, offset
    count = first & 0x7F
    if count == 0 or offset + count > len(data):
        raise ValueError("invalid DER length")
    length = int.from_bytes(data[offset : offset + count], "big")
    return length, offset + count


def walk_der(data: bytes, offset: int = 0, end: int | None = None) -> Iterator[tuple[int, bytes]]:
    """Yield (tag, value) for each TLV, recursing into constructed values."""
    if end is None:
        end = len(data)
    while offset < end:
        tag = data[offset]
        offset += 1
        try:
            length, offset = _read_length(data, offset)
        except ValueError:
            return
        if offset + length > end:
            return
        value = data[offset : offset + length]
        yield tag, value
        if tag & 0x20:
            yield from walk_der(value)
        offset += length


def extract_oids(der: bytes) -> list[str]:
    """Return unique OIDs found in a DER blob, preserving first-seen order."""
    found: list[str] = []
    seen: set[str] = set()
    try:
        nodes = list(walk_der(der))
    except Exception:
        return found
    for tag, value in nodes:
        if tag == 0x06:
            oid = decode_oid(value)
            if oid and oid not in seen:
                seen.add(oid)
                found.append(oid)
    return found


def encode_oid(oid: str) -> bytes:
    """Encode a dotted OID into DER payload bytes."""
    parts = [int(p) for p in oid.split(".")]
    if len(parts) < 2:
        raise ValueError("OID must have at least two arcs")
    out = bytearray([40 * parts[0] + parts[1]])
    for part in parts[2:]:
        stack = [part & 0x7F]
        part >>= 7
        while part:
            stack.append(0x80 | (part & 0x7F))
            part >>= 7
        out.extend(reversed(stack))
    return bytes(out)


def der_length(length: int) -> bytes:
    if length < 0x80:
        return bytes([length])
    raw = length.to_bytes((length.bit_length() + 7) // 8, "big")
    return bytes([0x80 | len(raw)]) + raw


def der_tlv(tag: int, value: bytes) -> bytes:
    return bytes([tag]) + der_length(len(value)) + value
