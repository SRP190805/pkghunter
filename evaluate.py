"""Scans decoys + real benign npm packages and prints a results table.
Real packages are fetched with `npm pack --ignore-scripts` (download only, nothing runs)."""
import subprocess
import sys
import tarfile
from pathlib import Path

from pkghunter.cli import load_context, run_checks
from pkghunter.scoring import score

ROOT = Path(__file__).resolve().parent
WORK = ROOT / "eval_work"
FLAG = {"MEDIUM", "HIGH", "CRITICAL"}

DECOYS = {   # True = should be flagged
    "decoy-clean": False, "decoy-fp-envloader": False, "decoy-honest-data": False,
    "decoy-lifecycle-hook": True, "decoy-git-dep": True, "decoy-obfuscated": True,
    "decoy-credential-reader": True, "decoy-agent-persistence": True,
    "decoy-combo": True, "decoy-evasion": True, "decoy-short-payload": True,
}
REAL_BENIGN = ["express", "lodash", "chalk", "axios", "left-pad", "commander", "debug", "uuid"]


def safe_unpack(tgz: Path, dest: Path) -> Path:
    dest.mkdir(parents=True, exist_ok=True)
    base = dest.resolve()
    with tarfile.open(tgz) as tf:
        for m in tf.getmembers():
            target = (base / m.name).resolve()
            if base not in target.parents and target != base:
                continue
            if m.issym() or m.islnk() or m.isdev():
                continue
            tf.extract(m, base, filter="data")
    return base / "package"


def fetch(name: str) -> Path:
    tgz_dir = WORK / "tarballs"
    tgz_dir.mkdir(parents=True, exist_ok=True)
    out = subprocess.run(["npm", "pack", name, "--ignore-scripts", "--silent",
                          "--pack-destination", str(tgz_dir)],
                         capture_output=True, text=True, timeout=120)
    if out.returncode != 0:
        raise RuntimeError(out.stderr.strip()[:200])
    tgz = tgz_dir / out.stdout.strip().splitlines()[-1]
    return safe_unpack(tgz, WORK / "unpacked" / name)


def scan(path: Path):
    findings = run_checks(load_context(path))
    return score(findings), findings


def main():
    rows = []
    for name, should in DECOYS.items():
        res, fnd = scan(ROOT / "decoys" / name)
        rows.append((name, "decoy", should, res, fnd))
    for name in REAL_BENIGN:
        try:
            res, fnd = scan(fetch(name))
            rows.append((name, "real", False, res, fnd))
        except Exception as e:
            print(f"skip {name}: {e}", file=sys.stderr)

    tp = fp = fn = tn = 0
    out = ["| Package | Type | Should flag | Verdict | Score | Rules fired | Result |",
           "|---|---|---|---|---|---|---|"]
    for name, kind, should, res, fnd in rows:
        flagged = res["verdict"] in FLAG
        tag = ("TP" if flagged else "FN") if should else ("FP" if flagged else "TN")
        tp += tag == "TP"; fp += tag == "FP"; fn += tag == "FN"; tn += tag == "TN"
        rules = ",".join(sorted({f.rule_id for f in fnd})) or "-"
        out.append(f"| {name} | {kind} | {'yes' if should else 'no'} | {res['verdict']} | "
                   f"{res['risk_score']} | {rules} | {tag} |")
    prec = tp / (tp + fp) if tp + fp else 0
    rec = tp / (tp + fn) if tp + fn else 0
    out += ["", f"TP={tp} FP={fp} FN={fn} TN={tn}  precision={prec:.2f}  recall={rec:.2f}"]
    text = "\n".join(out)
    print(text)
    (ROOT / "reports").mkdir(exist_ok=True)
    (ROOT / "reports" / "evaluation.md").write_text(text + "\n", encoding="utf-8")


if __name__ == "__main__":
    main()
