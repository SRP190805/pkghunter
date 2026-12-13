# Detection Heuristics (pkghunter rule catalogue)

| ID | Rule | Signal to look for | Default severity | Watch out for (false positives) |
|----|------|--------------------|------------------|---------------------------------|
| PKG-001 | Install-time lifecycle hook | `preinstall`, `install`, `postinstall`, `prepare`, `prepublish` in `scripts` | LOW | Many honest packages use `prepare` to build/husky |
| PKG-002 | Hook launches interpreter/downloader | `node -e`, `bun`, `curl ... \| sh`, `wget`, `powershell`, `base64 -d` inside the hook | HIGH | Native-addon packages legitimately run `node-gyp` |
| PKG-003 | Non-registry dependency source | `github:`, `git+https:`, `git://`, `http(s)://` tarball, `file:`, `user/repo` | MEDIUM | Internal monorepos, forks pinned on purpose |
| PKG-004 | Non-registry source in `optionalDependencies` | Same as PKG-003 but inside `optionalDependencies` | HIGH | Rare in honest packages. Failures there are tolerated, so attackers like it |
| PKG-005 | High-entropy long string | String literal > ~200 chars with Shannon entropy > ~5.0 bits/char | MEDIUM | Embedded fonts, source maps, minified bundles, test vectors |
| PKG-006 | Dynamic code execution on decoded data | `eval(`, `new Function(`, `vm.runIn*`, `child_process` fed by `Buffer.from(x,'base64')`, `atob`, `fromCharCode` | HIGH | Template engines, bundlers |
| PKG-007 | Credential-store access | `.npmrc`, `.aws/credentials`, `.ssh/`, `.env`, `.git-credentials`, `NPM_TOKEN`, `GITHUB_TOKEN`, enumerating `process.env` | MEDIUM (HIGH if same file also does network I/O) | Config loaders, auth CLIs |
| PKG-008 | Exfil indicators (stretch) | Hard-coded webhook/paste/IP URLs, `https.request`/`fetch` to non-obvious hosts | MEDIUM | Telemetry, update checks |
| PKG-009 | Agent/IDE/shell config modification | `.claude/settings.json`, `.vscode/tasks.json`, `.cursor/`, `.bashrc`, `.zshrc`, git hooks | HIGH | Scaffolding tools (create-*) |
| PKG-010 | Worm-like publishing behaviour (stretch) | `npm publish`, reading npm tokens then listing/modifying maintainer's packages | CRITICAL | Release tooling |

## Scoring idea (you design the final weights, Day 5)
- Single weak signal = low score. **Combos escalate**: hook + obfuscation, hook + credential access, credential access + network.
- Record WHY each weight was chosen. That reasoning goes in your Analysis section.

## Evaluation plan (this is your Results section)
Run on: 5 decoys + 5 popular benign packages you unpack yourself (e.g., express, lodash, chalk, axios, left-pad).
Build a table: package | expected verdict | actual verdict | TP/FP/FN. Then tune and re-run (before/after).

## Known blind spots (write these in Challenges/Future Scope)
Static scanning can't see code fetched at runtime, heavily split strings, native binaries, or logic hidden in transitive dependencies.

## v1.1 rules (file-level, metadata and archive checks, all static)
| ID | Rule | Signal |
|----|------|--------|
| PKG-011 | Disguised file | Magic bytes disagree with the extension (e.g. an ELF named logo.png) |
| PKG-012 | Native executable shipped | ELF/PE/Mach-O inside the package (.node addons rated LOW) |
| PKG-013 | Size anomaly | File > 5 MB, or package > 25 MB unpacked |
| PKG-014 | Appended data / header inconsistency | Bytes after PNG/JPEG/GIF end marker; WAV RIFF size or byte rate (bitrate) mismatch |
| PKG-015 | High-entropy binary | Whole-file entropy >= 7.2 bits/byte on unknown/executable types |
| PKG-016 | Hidden persistence or secret files | .claude/.cursor/.git/.vscode config dirs, .env, .npmrc, keys |
| PKG-017 | Embedded secrets | Private-key headers and token formats (redacted in output) |
| PKG-018 | Metadata anomalies | Typosquat names, absurd versions, malformed scripts/JSON, anonymous install hooks |
| PKG-019 | Archive anomalies | Path traversal, links, devices, setuid, bidi names, decompression bombs |
