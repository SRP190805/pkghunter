"""File-type sniffing by magic bytes (never trusts the file extension)."""
import math
from collections import Counter

TEXTLIKE = set(range(32, 127)) | {9, 10, 12, 13}


def byte_entropy(data: bytes) -> float:
    """Shannon entropy in bits per BYTE (max 8.0)."""
    if not data:
        return 0.0
    n = len(data)
    return -sum((c / n) * math.log2(c / n) for c in Counter(data).values())


def sniff(h: bytes) -> str:
    if not h:
        return "empty"
    if h.startswith(b"\x7fELF"):
        return "elf"
    if h[:2] == b"MZ" and len(h) >= 0x40:
        off = int.from_bytes(h[0x3C:0x40], "little")
        if off + 4 <= len(h) and h[off:off + 4] == b"PE\0\0":
            return "pe"
    if h[:4] in (b"\xfe\xed\xfa\xce", b"\xfe\xed\xfa\xcf", b"\xce\xfa\xed\xfe",
                 b"\xcf\xfa\xed\xfe", b"\xca\xfe\xba\xbe"):
        return "macho"
    if h.startswith(b"\x89PNG\r\n\x1a\n"):
        return "png"
    if h.startswith(b"\xff\xd8\xff"):
        return "jpeg"
    if h[:6] in (b"GIF87a", b"GIF89a"):
        return "gif"
    if h.startswith(b"PK\x03\x04"):
        return "zip"
    if h.startswith(b"\x1f\x8b"):
        return "gzip"
    if h.startswith(b"%PDF-"):
        return "pdf"
    if h.startswith(b"\x00asm"):
        return "wasm"
    if h.startswith(b"SQLite format 3\x00"):
        return "sqlite"
    if h.startswith(b"7z\xbc\xaf\x27\x1c"):
        return "7z"
    if h.startswith(b"Rar!"):
        return "rar"
    if h.startswith(b"wOF2"):
        return "woff2"
    if h.startswith(b"wOFF"):
        return "woff"
    if h.startswith(b"OggS"):
        return "ogg"
    if h.startswith(b"ID3"):
        return "mp3"
    if h[:4] == b"RIFF" and len(h) >= 12:
        return {b"WAVE": "wav", b"WEBP": "webp", b"AVI ": "avi"}.get(h[8:12], "riff")
    if len(h) >= 12 and h[4:8] == b"ftyp":
        return "mp4"
    if h.startswith(b"#!"):
        return "script"
    if b"\x00" not in h and sum(b in TEXTLIKE or b >= 0x80 for b in h) / len(h) > 0.95:
        return "text"
    return "unknown"
