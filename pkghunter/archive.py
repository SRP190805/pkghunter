"""Archive-level (tarball) inspection. Reads headers only; extraction is safe and never executes."""
import shutil
import tarfile
import tempfile
import unicodedata
from pathlib import Path
from .models import Finding, Severity

NPM_MTIME = 499162500            # npm normalises every file time to 1985-10-26
MAX_EXTRACT = 200 * 1024 * 1024
PLAIN_EXEC_OK = {".sh", ".js", ".mjs", ".cjs", ".py", ""}


def _f(sev, title, ev, why):
    return Finding("PKG-019", title, sev, "(archive)", ev[:120], why, "T1195.002")


def inspect_archive(path):
    """Return (findings, scan_root or None, tempdir or None)."""
    out, path = [], Path(path)
    try:
        tf = tarfile.open(path)
        members = tf.getmembers()
    except (tarfile.TarError, EOFError, OSError) as e:
        return [_f(Severity.MEDIUM, "Unreadable archive", str(e), "Corrupt archives can break scanners.")], None, None

    with tf:
        total, names, mtimes, fatal = 0, set(), set(), False
        for m in members:
            n = m.name
            parts = Path(n).parts
            total += m.size if m.isfile() else 0
            mtimes.add(m.mtime)
            if n.startswith("/") or ".." in parts:
                out.append(_f(Severity.HIGH, "Path traversal / absolute path", n,
                              "Extracting this could overwrite files outside the target folder."))
                fatal = True
            elif parts and parts[0] != "package":
                out.append(_f(Severity.MEDIUM, "Entry outside package/ folder", n,
                              "npm tarballs keep everything under package/."))
            if m.issym() or m.islnk():
                out.append(_f(Severity.MEDIUM, "Link inside archive", f"{n} -> {m.linkname}",
                              "Links can point at files outside the package."))
            if m.isdev() or m.isfifo():
                out.append(_f(Severity.HIGH, "Device or FIFO entry", n, "Never legitimate in a package."))
                fatal = True
            if m.mode & 0o6000:
                out.append(_f(Severity.HIGH, "setuid/setgid bit set", f"{n} mode {oct(m.mode)}",
                              "Privilege-escalation bits do not belong in a package."))
            if m.isfile() and m.mode & 0o111 and Path(n).suffix.lower() not in PLAIN_EXEC_OK | {".node"}:
                out.append(_f(Severity.LOW, "Executable bit on a non-script file", f"{n} mode {oct(m.mode)}",
                              "Unexpected permissions on data-type files."))
            if any(unicodedata.category(c) in ("Cc", "Cf") for c in n):
                out.append(_f(Severity.HIGH, "Hidden/control characters in file name", repr(n),
                              "Bidi/control characters can disguise a file's real name."))
            if n in names:
                out.append(_f(Severity.MEDIUM, "Duplicate entry", n, "Later entries silently overwrite earlier ones."))
            names.add(n)
        size = max(path.stat().st_size, 1)
        if total > MAX_EXTRACT or total / size > 200:
            out.append(_f(Severity.HIGH, "Possible decompression bomb",
                          f"{total // 1024} KB unpacked from {size // 1024} KB", "Huge expansion ratios can exhaust disk or memory."))
            fatal = True
        if len(members) > 10000:
            out.append(_f(Severity.LOW, "Very many files", str(len(members)), "Hard to review."))
        files_only = {mm.mtime for mm in members if mm.isfile()}
        if files_only and files_only != {NPM_MTIME}:
            out.append(_f(Severity.INFO, "File times differ from npm's normal value",
                          f"{len(files_only)} distinct mtimes", "Informational: not produced by a standard npm publish."))
        if fatal:
            return out, None, None

        tmp = Path(tempfile.mkdtemp(prefix="pkghunter_"))
        base = tmp.resolve()
        for m in members:
            target = (base / m.name).resolve()
            if base not in target.parents and target != base:
                continue
            if m.issym() or m.islnk() or m.isdev() or m.isfifo():
                continue
            try:
                tf.extract(m, base, filter="data")
            except (tarfile.TarError, OSError, ValueError):
                continue
        root = base / "package"
        return out, (root if root.is_dir() else base), tmp
