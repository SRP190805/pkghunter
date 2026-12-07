# pkghunter: Static Scanner for Suspicious npm Packages

> Labmentix Cybersecurity Training Program, Malware Analysis project

## What it does
TODO (2-3 lines, your words)

## Why (real-world motivation)
TODO: summarise the 2026 npm supply-chain wave this is inspired by, with 2-3 cited sources.

## Safety
Static analysis only. Package code is never executed. Do not commit real malware samples.

## Install & run
```bash
python -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python -m pkghunter.cli decoys/decoy-lifecycle-hook --json reports/out.json
pytest -q
```

## Rules implemented
See docs/heuristics.md. TODO: update this list as you implement each rule.

## Results
TODO: precision/recall table from your evaluation.

## Limitations
TODO

## License
MIT (add a LICENSE file)
