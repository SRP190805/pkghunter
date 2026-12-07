# Report Format

## JSON (machine-readable)
```json
{
  "package": "decoy-lifecycle-hook",
  "result": { "risk_score": 50, "verdict": "MEDIUM", "finding_count": 1 },
  "findings": [
    {
      "rule_id": "PKG-001",
      "title": "Install-time lifecycle hook",
      "severity": "MEDIUM",
      "file": "package.json",
      "evidence": "prepare: node -e \"console.log(...)\"",
      "explanation": "<your words: why this matters>",
      "mitre": "T1195.002"
    }
  ]
}
```

## Human-readable (Markdown/HTML) layout
1. Header: package name, version, scan date, scanner version
2. Verdict banner + risk score
3. Findings table sorted by severity (ID | Title | File | Evidence)
4. Per-finding explanation + recommended action
5. Footer: "Static analysis only. Package code was never executed."

## Recommended action wording (pick one per verdict)
- CLEAN/LOW: install normally, optionally with `--ignore-scripts`
- MEDIUM: review manually, install with `--ignore-scripts`
- HIGH/CRITICAL: do not install. Isolate, report, and rotate any secrets if already installed
