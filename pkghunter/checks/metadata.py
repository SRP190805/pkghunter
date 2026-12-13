import difflib
from ..models import Finding, Severity, PackageContext

POPULAR = ["express", "lodash", "react", "react-dom", "chalk", "axios", "debug", "commander",
           "request", "moment", "uuid", "left-pad", "async", "bluebird", "underscore", "webpack",
           "typescript", "eslint", "prettier", "jquery", "tslib", "yargs", "minimist", "glob",
           "rimraf", "semver", "dotenv", "cors", "mongoose", "colors", "inquirer", "fs-extra",
           "node-fetch", "cross-env", "nodemon", "jest", "mocha", "vue", "next", "body-parser"]
HOOKS = ("preinstall", "install", "postinstall", "prepare", "prepublish")


def _f(sev, title, ev, why):
    return Finding("PKG-018", title, sev, "package.json", ev[:120], why, "T1195.002")


def typosquat_of(name):
    if not isinstance(name, str) or name.startswith("@") or len(name) < 5 or name in POPULAR:
        return ""
    for pop in POPULAR:
        if len(pop) >= 5 and (difflib.SequenceMatcher(None, name, pop).ratio() >= 0.85
                              or sorted(name) == sorted(pop)):
            return pop
    return ""


def run(ctx: PackageContext) -> list:
    out, m = [], ctx.manifest
    if ctx.manifest_error:
        out.append(_f(Severity.MEDIUM, "Unparseable package.json", ctx.manifest_error,
                      "A manifest that tools cannot parse can hide behaviour from scanners."))
    if not isinstance(m, dict) or not m:
        return out

    pop = typosquat_of(m.get("name"))
    if pop:
        out.append(_f(Severity.MEDIUM, "Typosquat-like package name",
                      f"name '{m.get('name')}' is very close to popular '{pop}'",
                      "Typosquatting: lookalike names catch mistyped installs."))

    ver = str(m.get("version", ""))
    try:
        if int(ver.split(".")[0]) >= 50:
            out.append(_f(Severity.MEDIUM, "Unusually high version number", f"version {ver}",
                          "Very high versions are used in dependency-confusion attacks."))
    except ValueError:
        pass

    scripts = m.get("scripts")
    if scripts is not None and not isinstance(scripts, dict):
        out.append(_f(Severity.MEDIUM, "Malformed scripts field",
                      f"scripts is a {type(scripts).__name__}, not an object",
                      "Malformed manifests are a common way to confuse scanners."))
    elif isinstance(scripts, dict):
        for k in HOOKS:
            if k in scripts and not isinstance(scripts[k], str):
                out.append(_f(Severity.MEDIUM, "Malformed install hook", f"{k} script is not text",
                              "Malformed install hook."))
        has_hook = any(k in scripts for k in HOOKS)
        if has_hook and not (m.get("repository") or m.get("homepage") or m.get("license")):
            out.append(_f(Severity.MEDIUM, "Install hook without provenance metadata",
                          "no repository, homepage or license",
                          "Anonymous packages with install-time code deserve extra scrutiny."))

    bins = m.get("bin")
    paths = [bins] if isinstance(bins, str) else list(bins.values()) if isinstance(bins, dict) else []
    for b in paths:
        if isinstance(b, str) and not (ctx.root / b).exists():
            out.append(_f(Severity.LOW, "bin entry points to missing file", b[:60],
                          "Metadata that does not match the actual files."))
    return out
