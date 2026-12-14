# pkghunter report: decoy-combo

- Scan date: 2026-12-14
- Scanner version: 0.1.0
- **Verdict: CRITICAL** (risk score 100/100)
- Recommended action: Do not install. If already installed, treat the machine as compromised and rotate secrets.

Escalation combos: install hook + suspicious payload behaviour (+20)

## Findings

| ID | Severity | Title | File | Evidence |
|---|---|---|---|---|
| PKG-002 | HIGH | Hook launches interpreter or downloader | `package.json` | `postinstall: node -e "console.log('DECOY')"` |
| PKG-007 | HIGH | Credential-store access plus network I/O | `index.js` | `npm auth file` |
| PKG-018 | MEDIUM | Install hook without provenance metadata | `package.json` | `no repository, homepage or license` |
| PKG-001 | LOW | Install-time lifecycle hook | `package.json` | `postinstall: node -e "console.log('DECOY')"` |

## Why each finding matters

- **PKG-001** (package.json): 'postinstall' runs automatically at install, before anyone uses the package. ATT&CK T1195.002
- **PKG-002** (package.json): The install hook runs inline JavaScript (node -e). ATT&CK T1195.002
- **PKG-007** (index.js): This file references secrets stores and also talks to the network, a theft-and-send pattern. ATT&CK T1552.001
- **PKG-018** (package.json): Anonymous packages with install-time code deserve extra scrutiny. ATT&CK T1195.002

_Static analysis only. Package code was never executed._
