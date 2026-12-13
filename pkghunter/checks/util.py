def iter_texts(ctx, exts=None):
    """Yield (relative_path, text) for each readable file. Never executes anything."""
    for p in ctx.files:
        if exts and p.suffix not in exts:
            continue
        try:
            text = p.read_text(encoding="utf-8", errors="replace")
        except OSError:
            continue
        yield str(p.relative_to(ctx.root)), text
