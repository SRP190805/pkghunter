"""File-level anomalies: disguised types, shipped binaries, sizes, media headers, entropy, hidden files.
Reads bytes only. Nothing is executed or opened with any viewer/player."""
import struct
from ..models import Finding, Severity, PackageContext
from .magic import sniff, byte_entropy

HEAD = 4096
MAX_FILES = 5000
BIG_FILE = 5 * 1024 * 1024
BIG_TOTAL = 25 * 1024 * 1024
ENTROPY_BIN = 7.2

EXEC_TYPES = {"elf", "pe", "macho"}
BINARY_ARCHIVE = EXEC_TYPES | {"zip", "gzip", "7z", "rar", "wasm", "sqlite"}
MEDIA_EXT = {
    ".png": {"png"}, ".jpg": {"jpeg"}, ".jpeg": {"jpeg"}, ".gif": {"gif"}, ".pdf": {"pdf"},
    ".wav": {"wav"}, ".webp": {"webp"}, ".mp4": {"mp4"}, ".woff2": {"woff2"},
    ".woff": {"woff"}, ".ogg": {"ogg"}, ".mp3": {"mp3", "unknown"},
}
TEXT_EXT = {".js", ".mjs", ".cjs", ".json", ".md", ".txt", ".ts", ".css", ".html", ".map",
            ".yml", ".yaml", ".svg", ".sh", ".py", ".lock", ".xml", ".csv"}
KNOWN_TYPES = (set().union(*MEDIA_EXT.values()) - {"unknown"}) | BINARY_ARCHIVE | {"text", "script"}
SKIP_ENTROPY_EXT = {".ttf", ".otf", ".eot", ".ico", ".cur", ".bmp", ".node"}
PNG_END = b"\x00\x00\x00\x00IEND\xaeB`\x82"
PERSIST_DIRS = {".claude": Severity.HIGH, ".cursor": Severity.HIGH, ".git": Severity.MEDIUM}
SECRET_FILES = {".env", ".npmrc", ".git-credentials", "id_rsa", "id_ed25519"}
SECRET_EXT = {".pem", ".key", ".p12", ".pfx"}


def _f(rule, title, sev, rel, evidence, why, mitre="T1027"):
    return Finding(rule, title, sev, rel, evidence[:120], why, mitre)


def wav_issues(path, size):
    """Check RIFF/WAV header consistency (declared sizes, and byte rate = bitrate / 8)."""
    issues, info = [], ""
    with open(path, "rb") as f:
        hdr = f.read(12)
        if len(hdr) < 12:
            return ["truncated WAV header"], info
        declared = struct.unpack("<I", hdr[4:8])[0] + 8
        if declared != size:
            issues.append(f"RIFF header says {declared} bytes, file is {size}")
        pos, fmt = 12, None
        for _ in range(64):
            if pos + 8 > size:
                break
            f.seek(pos)
            cid, csz = struct.unpack("<4sI", f.read(8))
            if cid == b"fmt " and csz >= 16:
                fmt = struct.unpack("<HHIIHH", f.read(16))
            if cid == b"data":
                if pos + 8 + csz > size:
                    issues.append("data chunk longer than file")
                break
            pos += 8 + csz + (csz & 1)
        if fmt:
            _, ch, rate, byte_rate, _, bits = fmt
            expected = rate * ch * bits // 8
            info = f"{rate}Hz {bits}-bit {ch}ch -> {expected * 8 // 1000} kbps expected"
            if byte_rate != expected:
                issues.append(f"byte rate {byte_rate} != {expected} implied by header "
                              f"(bitrate {byte_rate * 8 // 1000} vs {expected * 8 // 1000} kbps)")
    return issues, info


def appended_issue(path, t, size):
    """Media files must END with their format's end marker; extra bytes = hidden payload."""
    if size > BIG_FILE or t not in ("png", "jpeg", "gif"):
        return ""
    with open(path, "rb") as fh:
        data = fh.read()
    if t == "png" and not data.endswith(PNG_END):
        idx = data.rfind(b"IEND")
        return f"{len(data) - idx - 8} bytes after PNG end" if idx != -1 else "no PNG end chunk"
    if t == "jpeg":
        idx = data.rfind(b"\xff\xd9")
        if idx == -1:
            return "no JPEG end marker"
        if len(data) - (idx + 2) > 0:
            return f"{len(data) - idx - 2} bytes after JPEG end"
    if t == "gif" and data[-1:] != b"\x3b":
        return "no GIF trailer byte at end"
    return ""


def run(ctx: PackageContext) -> list:
    findings, total, count, seen = [], 0, 0, set()
    for p in sorted(ctx.root.rglob("*")):
        if p.is_symlink() or not p.is_file():
            continue
        rel_path = p.relative_to(ctx.root)
        if "node_modules" in rel_path.parts:
            continue
        count += 1
        if count > MAX_FILES:
            break
        rel = str(rel_path)
        try:
            size = p.stat().st_size
            with open(p, "rb") as fh:
                head = fh.read(HEAD)
        except OSError:
            continue
        total += size
        ext, t = p.suffix.lower(), sniff(head)

        # PKG-011: disguised file (extension lies about content)
        if ext in MEDIA_EXT and t not in MEDIA_EXT[ext] and t in KNOWN_TYPES:
            findings.append(_f("PKG-011", "Disguised file: extension does not match content",
                               Severity.HIGH, rel, f"{rel} is really '{t}', extension says '{ext}'",
                               "Attackers rename programs or scripts to look like images or media."))
        elif ext in TEXT_EXT and t in BINARY_ARCHIVE:
            findings.append(_f("PKG-011", "Disguised file: text extension, binary content",
                               Severity.HIGH, rel, f"{rel} is really '{t}', extension says '{ext}'",
                               "A source/text file that is really a binary or archive is a red flag."))

        # PKG-012: native executable shipped
        if t in EXEC_TYPES:
            expected = ext == ".node"
            findings.append(_f("PKG-012", "Native executable in package",
                               Severity.LOW if expected else Severity.HIGH, rel,
                               f"{rel} is a '{t}' binary",
                               "Compiled binaries cannot be reviewed as source; .node addons are the normal exception."
                               , "T1195.002"))

        # PKG-013: size anomalies
        if size > BIG_FILE and ext != ".node":
            findings.append(_f("PKG-013", "Unusually large file", Severity.MEDIUM, rel,
                               f"{rel}: {size // 1024} KB", "Large opaque files can hide payloads."))

        # PKG-014: appended data / media header inconsistency (incl. WAV bitrate)
        issues = []
        if t == "wav":
            wi, _info = wav_issues(p, size)
            issues += wi
        else:
            ai = appended_issue(p, t, size)
            if ai:
                issues.append(ai)
        for i in issues:
            findings.append(_f("PKG-014", "Media file with appended data or inconsistent header",
                               Severity.HIGH, rel, f"{rel}: {i}",
                               "Extra bytes or impossible header values often mean data was hidden in the file."))

        # PKG-015: packed/encrypted binary blob
        if size >= HEAD and ext not in SKIP_ENTROPY_EXT and t in ({"unknown", "wasm"} | EXEC_TYPES):
            with open(p, "rb") as fh:
                h = byte_entropy(fh.read(1 << 20))
            if h >= ENTROPY_BIN:
                findings.append(_f("PKG-015", "High-entropy binary (packed or encrypted)", Severity.MEDIUM,
                                   rel, f"{rel}: {h:.2f} bits/byte (max 8.0)",
                                   "Packed or encrypted data hides what the file does."))

        # PKG-016: persistence dirs and secret files shipped
        for part in rel_path.parts[:-1]:
            sev = PERSIST_DIRS.get(part)
            if part == ".vscode" and rel_path.name in {"tasks.json", "settings.json", "launch.json"}:
                sev = Severity.MEDIUM
            if sev and (part, rel_path.name if part == ".vscode" else "") not in seen:
                seen.add((part, rel_path.name if part == ".vscode" else ""))
                findings.append(_f("PKG-016", "Hidden config/persistence content shipped", sev, rel,
                                   f"{rel}", "Agent/IDE/repo folders can auto-run commands or leak history.",
                                   "T1546"))
        if rel_path.name in SECRET_FILES or ext in SECRET_EXT:
            findings.append(_f("PKG-016", "Credential-type file shipped", Severity.HIGH, rel, rel,
                               "npm never publishes .npmrc; keys and .env files should never be in a package.",
                               "T1552.001"))

    if total > BIG_TOTAL:
        findings.append(_f("PKG-013", "Unusually large package", Severity.LOW, ".",
                           f"{total // (1024 * 1024)} MB unpacked", "Very large packages are harder to review."))
    return findings
