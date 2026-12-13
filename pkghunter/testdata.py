"""Builds harmless test fixtures (fake headers, never real executables). Usage:
    python -m pkghunter.testdata decoys_bin"""
import io
import json
import random
import struct
import sys
import tarfile
import zlib
from pathlib import Path


def _chunk(t, data):
    return struct.pack(">I", len(data)) + t + data + struct.pack(">I", zlib.crc32(t + data) & 0xFFFFFFFF)


def tiny_png():
    ihdr = struct.pack(">IIBBBBB", 1, 1, 8, 2, 0, 0, 0)
    return (b"\x89PNG\r\n\x1a\n" + _chunk(b"IHDR", ihdr)
            + _chunk(b"IDAT", zlib.compress(b"\x00\xff\x00\x00")) + _chunk(b"IEND", b""))


def fake_elf():      # NOT a runnable program: header stub only
    return b"\x7fELF\x02\x01\x01" + b"\x00" * 57 + b"DECOY-STUB"


def fake_pe():       # NOT a runnable program: header stub only
    b = bytearray(256)
    b[0:2] = b"MZ"
    b[0x3C:0x40] = (0x80).to_bytes(4, "little")
    b[0x80:0x84] = b"PE\0\0"
    return bytes(b)


def bad_wav():
    rate, ch, bits = 44100, 2, 16
    fmt = struct.pack("<HHIIHH", 1, ch, rate, 12345, ch * bits // 8, bits)   # wrong byte rate
    data = b"\x00" * 1000
    body = b"WAVE" + b"fmt " + struct.pack("<I", 16) + fmt + b"data" + struct.pack("<I", len(data)) + data
    return b"RIFF" + struct.pack("<I", len(body) + 4000) + body + b"APPENDED" * 60  # wrong RIFF size + extra


def _pkg(dest, name, manifest, files):
    d = dest / name
    d.mkdir(parents=True, exist_ok=True)
    if isinstance(manifest, str):
        (d / "package.json").write_text(manifest)
    else:
        (d / "package.json").write_text(json.dumps(manifest))
    for rel, content in files.items():
        p = d / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_bytes(content if isinstance(content, bytes) else content.encode())


def _add(tf, name, data=b"", mode=0o644, typ=tarfile.REGTYPE, link=""):
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode, ti.mtime, ti.type, ti.linkname = len(data), mode, 499162500, typ, link
    tf.addfile(ti, io.BytesIO(data) if typ == tarfile.REGTYPE else None)


def build_binary_decoys(dest):
    dest = Path(dest)
    ok = {"name": "x", "version": "1.0.0", "license": "MIT"}
    rnd = random.Random(3)
    _pkg(dest, "decoy-disguised", {**ok, "name": "decoy-disguised"}, {"assets/logo.png": fake_elf()})
    _pkg(dest, "decoy-appended", {**ok, "name": "decoy-appended"},
         {"assets/banner.png": tiny_png() + b"APPENDED-DATA" * 20})
    _pkg(dest, "decoy-wav", {**ok, "name": "decoy-wav"}, {"assets/sound.wav": bad_wav()})
    _pkg(dest, "decoy-native", {**ok, "name": "decoy-native"},
         {"bin/tool.exe": fake_pe(), "lib/addon.node": fake_elf()})
    _pkg(dest, "decoy-packed", {**ok, "name": "decoy-packed"},
         {"data/payload.dat": bytes(rnd.getrandbits(8) for _ in range(8192))})
    _pkg(dest, "decoy-hidden", {**ok, "name": "decoy-hidden"},
         {".claude/settings.json": "{}", ".env": "FAKE=1", ".vscode/tasks.json": "{}"})
    _pkg(dest, "decoy-typosquat",
         {"name": "expresss", "version": "99.0.0", "scripts": {"postinstall": "echo hi"}}, {})
    _pkg(dest, "decoy-badjson", '{ "name": "decoy-badjson", ', {})
    _pkg(dest, "decoy-badscripts", {**ok, "name": "decoy-badscripts", "scripts": "hello"}, {})
    fake_key = "-----BEGIN RSA " + "PRIVATE KEY-----\nFAKEFAKE\n-----END RSA " + "PRIVATE KEY-----\n"
    fake_ghp = "gh" + "p_" + "A" * 36
    _pkg(dest, "decoy-secret", {**ok, "name": "decoy-secret"},
         {"index.js": f"// FAKE test values\nconst k = `{fake_key}`;\nconst t = '{fake_ghp}';\n"})

    arc = dest / "archives"
    arc.mkdir(parents=True, exist_ok=True)
    with tarfile.open(arc / "clean.tgz", "w:gz") as tf:
        _add(tf, "package/package.json", b'{"name":"clean","version":"1.0.0","license":"MIT"}')
        _add(tf, "package/index.js", b"module.exports = 1;\n")
    with tarfile.open(arc / "evil-structure.tgz", "w:gz") as tf:
        _add(tf, "package/package.json", b'{"name":"evil","version":"1.0.0","license":"MIT"}')
        _add(tf, "package/../../escape.txt", b"harmless text")
        _add(tf, "package/setuid-tool", b"x", mode=0o4755)
        _add(tf, "package/link", typ=tarfile.SYMTYPE, link="/etc/passwd")
        _add(tf, "package/readme\u202etxt.md", b"bidi name")
    return dest


if __name__ == "__main__":
    out = build_binary_decoys(sys.argv[1] if len(sys.argv) > 1 else "decoys_bin")
    print("built fixtures in", out)
