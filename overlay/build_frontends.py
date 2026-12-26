"""Build the dashboard and TUI front ends into the package before the wheel.

    python overlay/build_frontends.py <upstream-checkout> [--notes FILE]

Both are TypeScript projects. A source install builds them on the user's
machine the first time they are used; a wheel has no source to build from, so
`hermes dashboard` and `hermes --tui` would exit. Upstream already looks for a
prebuilt copy in hermes_cli/web_dist/ and hermes_cli/tui_dist/ — where its own
Nix and Docker builds put them.

The result is that the air-gapped machine never runs a JavaScript package
manager: the dashboard needs nothing but the [web] extra, the TUI only a node
binary.

Since v0.23.1 upstream's monorepo is a pnpm workspace (pnpm-lock.yaml,
pnpm-workspace.yaml) and refuses npm outright. Older tags, on npm, are built
by the tooling at the horo-v0.23 tag of this repository.

Security, in the same spirit as security_bump.py for Python:

* Packages with a published advisory are raised to the nearest fixed version
  in the same major, if that version is past upstream's cooldown
  (pnpm-workspace.yaml minimumReleaseAge, 14 days). Upstream's own overrides
  and exact pins are edited in place; anything else gets a new override.
* A front end that still carries an advisory afterwards is NOT bundled. The
  wheel ships without it and the release notes say why. Whether a package
  reaches a bundle is read from the build output (the same source as the
  SBOM), not assumed from the dependency tree, so a package tree-shaken out
  does not cost a front end.

Only the workspaces a bundled front end builds from — and the root, whose
tools build them — are installed, audited and raised. The Desktop app's and
the test suite's dependencies never reach the wheel.

pnpm runs with --ignore-scripts: install scripts are where npm-registry
supply-chain attacks execute, and neither build needs one.

Writes the bundled front ends to horo-build.json ("frontends") so the verify
step checks each one is present — and each dropped one absent.
"""
from __future__ import annotations

import argparse
import datetime as dt
import json
import os
import re
import shlex
import shutil
import subprocess
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import sbom  # noqa: E402
import sonatype  # noqa: E402

# name in horo-build.json → (pnpm workspace directory, packaged directory)
FRONTENDS = {"dashboard": ("web", "web_dist"), "tui": ("ui-tui", "tui_dist")}
# Upstream's pnpm-workspace.yaml: minimumReleaseAge 20160 minutes. A fix newer
# than that is reported, not taken (pnpm would refuse to lock it anyway).
COOLDOWN_DAYS = 14
# The TUI passes undici's WebSocket as the fallback for a Node without a global
# one; Node has had one since 22 and upstream requires 26. undici draws
# advisories often (6.29.1, which v1.1.1 pins, has four), so it is taken out:
# from the source and the manifest, then re-locked. (file, exact line)
UNDICI_LINES = [
    ("ui-tui/src/gatewayClient.ts", "import { WebSocket as UndiciWebSocket } from 'undici'\n"),
    ("ui-tui/src/gatewayClient.ts", "      fallbackWebSocket: UndiciWebSocket as unknown as typeof WebSocket,\n"),
]
# The Python scripts the TUI runs, looked up in scripts/ beside entry.js.
# gateway_bootstrap.py connects it to its gateway: without it the TUI draws its
# screen and retries forever.
TUI_HELPERS = ("gateway_bootstrap.py", "clipboard_image.py")
# `npm view` only, to list release dates: it reads the registry and builds no
# dependency tree, which upstream's .npmrc refuses.
NPM = shlex.split(os.environ.get("HORO_NPM", "npm"))


def pnpm_cmd(root: Path) -> list[str]:
    """HORO_PNPM, else the pnpm upstream pins in pm/lock.json (its preinstall
    refuses any other), fetched by npx."""
    if os.environ.get("HORO_PNPM"):
        return shlex.split(os.environ["HORO_PNPM"])
    version = json.loads((root / "pm" / "lock.json").read_text(encoding="utf-8"))["packages"]["pnpm"]["version"]
    return ["npx", "-y", f"pnpm@{version}"]


PNPM: list[str] = []


def run(cmd: list[str], cwd: Path) -> None:
    print(f"[frontends] $ {' '.join(cmd)}  (in {cwd.name}/)", flush=True)
    subprocess.run(cmd, cwd=cwd, check=True)


# ── the workspace ───────────────────────────────────────────────────────────
WORKSPACE = "pnpm-workspace.yaml"


def yaml_block(lines: list[str], key: str) -> tuple[int, int]:
    """[start, end) of the lines under a top-level `key:` in a flat YAML
    file such as pnpm-workspace.yaml; (-1, -1) when absent."""
    try:
        start = lines.index(f"{key}:") + 1
    except ValueError:
        return -1, -1
    end = start
    while end < len(lines) and (not lines[end].strip() or lines[end].startswith((" ", "#"))):
        end += 1
    return start, end


def workspace_dirs(root: Path) -> dict[str, str]:
    """{package name: directory} for every workspace package."""
    lines = (root / WORKSPACE).read_text(encoding="utf-8").splitlines()
    start, end = yaml_block(lines, "packages")
    out = {}
    for ln in lines[start:end]:
        m = re.fullmatch(r"\s+-\s+['\"]?([^'\"#]+?)['\"]?\s*(#.*)?", ln)
        if not m:
            continue
        for d in sorted(root.glob(m.group(1))):
            if (d / "package.json").is_file():
                name = json.loads((d / "package.json").read_text(encoding="utf-8")).get("name")
                out[name] = str(d.relative_to(root))
    return out


def built_dirs(root: Path) -> list[str]:
    """The front ends' workspaces and every workspace they depend on."""
    by_name = workspace_dirs(root)
    todo = [ws for ws, _ in FRONTENDS.values()]
    seen: list[str] = []
    while todo:
        d = todo.pop()
        if d in seen:
            continue
        seen.append(d)
        pj = json.loads((root / d / "package.json").read_text(encoding="utf-8"))
        for section in ("dependencies", "devDependencies", "optionalDependencies"):
            for name, spec in pj.get(section, {}).items():
                if str(spec).startswith("workspace:") and name in by_name:
                    todo.append(by_name[name])
    return sorted(seen)


def importers(root: Path) -> set[str]:
    """pnpm audit's path prefix for each installed project: `.` for the root,
    the directory with `/` as `__` for a workspace."""
    return {"."} | {d.replace("/", "__") for d in built_dirs(root)}


def manifests(root: Path) -> list[str]:
    """The root and the built workspaces' package.json: the manifests whose
    exact pins a bump may move."""
    return ["package.json"] + [f"{d}/package.json" for d in built_dirs(root)]


def install(root: Path, locked: bool) -> None:
    """Install the front ends' workspaces and their workspace dependencies
    from the lock. With `locked` false, first re-resolve the lock for the whole
    workspace — the lock serves every project, a filtered resolution only part."""
    if not locked:
        run([*PNPM, "install", "--lockfile-only", "--no-frozen-lockfile", "--ignore-scripts"], root)
    # By package name: `<name>...` is the project and the workspace projects
    # it depends on (web's type-check reaches into apps/shared).
    names = {d: n for n, d in workspace_dirs(root).items()}
    filters = [a for ws, _ in FRONTENDS.values() for a in ("--filter", f"{names[ws]}...")]
    run([*PNPM, "install", "--frozen-lockfile", "--ignore-scripts", *filters], root)


# ── semver, just enough for npm advisory ranges ─────────────────────────────
def vtuple(v: str) -> tuple[int, ...] | None:
    m = re.fullmatch(r"v?(\d+)\.(\d+)\.(\d+)", v.strip())
    return tuple(map(int, m.groups())) if m else None


def satisfies(version: str, rng: str) -> bool:
    """npm range as printed by an audit: `||` of space-separated comparators,
    or `a - b`. Unknown syntax counts as affected — fail closed."""
    v = vtuple(version)
    if v is None:
        return True
    for alt in rng.split("||"):
        alt = alt.strip()
        if alt in ("", "*"):
            return True
        hyphen = re.fullmatch(r"(\S+)\s+-\s+(\S+)", alt)
        comps = [f">={hyphen.group(1)}", f"<={hyphen.group(2)}"] if hyphen else alt.split()
        ok = True
        for c in comps:
            m = re.fullmatch(r"(>=|<=|>|<|=)?(\S+)", c)
            b = vtuple(m.group(2)) if m else None
            if b is None:
                return True
            op = m.group(1) or "="
            ok &= {"<": v < b, "<=": v <= b, ">": v > b, ">=": v >= b, "=": v == b}[op]
        if ok:
            return True
    return False


# ── audit and bump ──────────────────────────────────────────────────────────
def locked_versions(root: Path, name: str) -> set[str]:
    return {v for (n, v) in sbom.pnpm_lock(root) if n == name}


def relock(root: Path, names: set[str]) -> None:
    """Re-resolve the lock after overrides or pins moved, then move these
    packages to what the edited overrides now allow: an install keeps a
    locked version that still satisfies a package's own range."""
    run([*PNPM, "install", "--lockfile-only", "--no-frozen-lockfile", "--ignore-scripts"], root)
    run([*PNPM, "update", "--recursive", "--lockfile-only", "--no-frozen-lockfile", "--ignore-scripts",
         *sorted(names)], root)


def audit(root: Path, dev: bool = False) -> dict:
    """{package: {"installed": [...], "ranges": [...], "advisories": [...]}} for
    the built projects: runtime dependencies, or with `dev` the build and test
    tools too. pnpm audits the whole lock; findings reached only from other
    projects (the Desktop app, the test suite) are left out."""
    cmd = [*PNPM, "audit", "--json"] + ([] if dev else ["--prod"])
    r = subprocess.run(cmd, cwd=root, capture_output=True, text=True)
    try:
        advisories = json.loads(r.stdout)["advisories"]
    except (ValueError, KeyError):
        sys.exit(f"[frontends] pnpm audit produced no report "
                 f"(exit {r.returncode}): {(r.stderr or r.stdout).strip()[:300]}")
    ours = importers(root)
    out: dict[str, dict] = {}
    for a in advisories.values():
        findings = [f for f in a.get("findings", [])
                    if any(p.split(">", 1)[0] in ours for p in f.get("paths", []))]
        if not findings:
            continue
        name = a["module_name"]
        g = out.setdefault(name, {"installed": [], "ranges": [], "advisories": []})
        g["installed"] = sorted({*g["installed"], *(f["version"] for f in findings)})
        g["ranges"] = sorted({*g["ranges"], a["vulnerable_versions"]})
        g["advisories"].append(f"{a.get('severity')} {a.get('github_advisory_id') or a.get('id')} "
                               f"{a.get('title', '')}")
    return out


def installed_packages(root: Path) -> dict[str, tuple[str, str]]:
    """{purl: (name, version)} for every package pnpm installed: the entries of
    node_modules/.pnpm, named `<name with / as +>@<version>[_<peers>]`."""
    out = {}
    store = root / "node_modules" / ".pnpm"
    for d in store.iterdir() if store.is_dir() else []:
        m = re.fullmatch(r"(@[^+@]+\+[^@]+|[^@]+)@([^_()]+)(_.*)?", d.name)
        if not m or not d.is_dir():
            continue
        name = m.group(1).replace("+", "/", 1) if m.group(1).startswith("@") else m.group(1)
        out[sonatype.npm_purl(name, m.group(2))] = (name, m.group(2))
    return out


def sonatype_findings(root: Path) -> dict:
    """Sonatype's advisories on every npm package this build installed, in the
    same shape as audit(). pnpm audit reads GitHub's global advisory database;
    undici's October advisories were in Sonatype's data before that, and the
    mirror judges by Sonatype's."""
    if not sonatype.available():
        return {}
    inst = installed_packages(root)
    out: dict[str, dict] = {}
    for purl, vulns in sonatype.report(list(inst)).items():
        if vulns:
            name, ver = inst[purl]
            f = out.setdefault(name, {"installed": [], "ranges": [], "advisories": [], "sonatype": set()})
            f["installed"].append(ver)
            f["sonatype"].add(ver)
            f["advisories"] += [f"sonatype {x.get('cve') or x.get('id')} {x.get('title', '')[:60]}" for x in vulns]
    return out


def nearest_fix(name: str, installed: str, ranges: list[str],
                check_sonatype: bool = False) -> tuple[str | None, str]:
    """Smallest release above `installed`, same major, outside every advisory
    range, older than the cooldown — and, with `check_sonatype`, one Sonatype
    reports clean. Returns (version, note): the note says why there is no
    version, or — when only a partial step exists — what still remains.

    No Sonatype-clean release past the cooldown, but one that clears pnpm
    audit's advisories: that one is returned, with a note. Raising part of the
    way keeps the front end's audit clean (so it stays bundled); the release
    gate (sonatype_check.py) still holds the release on what remains."""
    r = subprocess.run([*NPM, "view", name, "time", "--json"], capture_output=True, text=True)
    try:
        times = json.loads(r.stdout)
    except ValueError:
        return None, f"cannot list {name} releases"
    cur = vtuple(installed)
    cutoff = dt.datetime.now(dt.timezone.utc) - dt.timedelta(days=COOLDOWN_DAYS)
    ready, waiting = [], []
    for ver, when in sorted(((k, t) for k, t in times.items() if vtuple(k)), key=lambda kv: vtuple(kv[0])):
        vt = vtuple(ver)
        if cur is None or vt <= cur or vt[0] != cur[0]:
            continue
        if any(satisfies(ver, rg) for rg in ranges):
            continue
        published = dt.datetime.fromisoformat(when.replace("Z", "+00:00"))
        (waiting if published > cutoff else ready).append((ver, published))
    purl = lambda v: sonatype.npm_purl(name, v)  # noqa: E731
    pick = (lambda vs: sonatype.first_clean(purl, vs)) if check_sonatype else (lambda vs: vs[0] if vs else None)
    fix = pick([v for v, _ in ready])
    if fix:
        return fix, ""
    later = pick([v for v, _ in waiting])
    if later:
        until = dict(waiting)[later] + dt.timedelta(days=COOLDOWN_DAYS)
        why = f"fix {later} is in the {COOLDOWN_DAYS}-day cooldown until {until:%Y-%m-%d}"
    else:
        why = f"no fixed release in major {cur[0] if cur else '?'}"
    if check_sonatype and ready and ranges:
        return ready[0][0], f"Sonatype still flags it: {why}"
    return None, why


def major_of(spec: str) -> int | None:
    m = re.search(r"(\d+)", spec)
    return int(m.group(1)) if m else None


def set_override(root: Path, key: str | None, name: str, major: int, version: str) -> list[str]:
    """In pnpm-workspace.yaml's `overrides:`, point every entry for this major
    of `name` (`name` or `name@^major`; never a `parent>child` selector) at
    `version`. With `key`, add that entry when none matched. Returns the keys
    written."""
    path = root / WORKSPACE
    lines = path.read_text(encoding="utf-8").splitlines()
    start, end = yaml_block(lines, "overrides")
    written = []
    for i in range(max(start, 0), max(end, 0)):
        m = re.fullmatch(r"(\s+)(['\"]?)([^'\"#:]+)\2:\s*['\"]?([^'\"#\s]+)['\"]?\s*(#.*)?", lines[i])
        if not m or ">" in m.group(3):
            continue
        k, val = m.group(3), m.group(4)
        if (k == name and major_of(val) == major) or \
           (k.startswith(name + "@") and major_of(k[len(name) + 1:]) == major):
            lines[i] = f"{m.group(1)}{m.group(2)}{k}{m.group(2)}: {version}"
            written.append(k)
    if not written and key:
        entry = f"  '{key}': {version}"
        if start < 0:
            lines += ["", "overrides:", entry]
        else:
            lines.insert(end, entry)
        written.append(key)
    if written:
        path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    return written


def pin(root: Path, name: str, major: int, version: str, allow_new: bool) -> str | None:
    """Raise the `major` line of `name` to `version`, where upstream already
    controls it: overrides in pnpm-workspace.yaml (`name` or `name@^major`, as
    upstream writes them for packages installed in two majors) and exact pins
    in the built manifests. Other majors of the same package are left alone.

    Only when upstream controls nothing for it, and `allow_new`, is an
    override `name@^major` added. Returns how it was raised, or None."""
    edited = [f"override {k}" for k in set_override(root, None, name, major, version)]
    for rel in manifests(root):
        pj = root / rel
        if not pj.is_file():
            continue
        d = json.loads(pj.read_text(encoding="utf-8"))
        hit = [s for s in ("dependencies", "devDependencies", "optionalDependencies")
               if isinstance(d.get(s, {}).get(name), str) and major_of(d[s][name]) == major]
        for section in hit:
            d[section][name] = version
        if hit:
            pj.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
            edited.append(f"pin in {rel}")
    if edited:
        # A pin alone is not enough for a package other packages peer-depend
        # on: a peer range lets the resolver reach past the exact pins. A
        # matching override holds every copy.
        if not any(e.startswith("override") for e in edited):
            set_override(root, f"{name}@^{major}", name, major, version)
        return ", ".join(edited)
    if not allow_new:
        return None
    set_override(root, f"{name}@^{major}", name, major, version)
    return f"new override {name}@^{major}"


def drop_undici(root: Path) -> list[str]:
    """Take undici out of the TUI (see UNDICI_LINES) and re-lock. Fails closed
    when upstream's source is not the one checked."""
    for rel, line in UNDICI_LINES:
        f = root / rel
        text = f.read_text(encoding="utf-8")
        if text.count(line) != 1:
            sys.exit(f"[frontends] {rel}: expected one line {line.strip()!r}")
        f.write_text(text.replace(line, ""), encoding="utf-8")
    left = [str(p.relative_to(root)) for p in (root / "ui-tui" / "src").rglob("*.ts*")
            if "__tests__" not in p.parts and re.search(r"""['"]undici['"]""", p.read_text(encoding="utf-8"))]
    if left:
        sys.exit(f"[frontends] undici is also used in {left}")
    pj = root / "ui-tui" / "package.json"
    d = json.loads(pj.read_text(encoding="utf-8"))
    old = d["dependencies"].pop("undici")
    pj.write_text(json.dumps(d, indent=2) + "\n", encoding="utf-8")
    run([*PNPM, "install", "--lockfile-only", "--no-frozen-lockfile", "--ignore-scripts"], root)
    return [f"- undici {old} removed from the TUI: it uses Node's own WebSocket"]


def bump(root: Path) -> list[str]:
    """Raise everything the built projects install, build tools included.
    Those never reach the wheel, but they run in the build — and the goal is
    no known advisory anywhere in the pipeline. Whether a front end is bundled
    is still decided by its runtime dependencies alone (see main).

    Two rounds. The first only moves overrides and pins upstream already has;
    raising a parent often fixes its children, and an override that fights a
    parent's exact pin breaks the resolver. The second adds overrides for
    whatever is still flagged."""
    notes, unfixed = [], {}
    for allow_new in (False, True):
        findings = audit(root, dev=True)
        for name, f in sonatype_findings(root).items():
            g = findings.setdefault(name, {"installed": sorted(locked_versions(root, name)), "ranges": [],
                                           "advisories": []})
            g["advisories"] = g["advisories"] + f["advisories"]
            g["sonatype"] = f["sonatype"]
        changed = set()
        expected: dict[tuple[str, int], str] = {}
        unfixed = {}
        for name, f in sorted(findings.items()):
            # One package may be installed in several majors; each is its own line.
            by_major: dict[int, str] = {}
            for v in f["installed"]:
                vt = vtuple(v)
                if vt and (any(satisfies(v, rg) for rg in f["ranges"]) or v in f.get("sonatype", ())):
                    if vt[0] not in by_major or vt > vtuple(by_major[vt[0]]):
                        by_major[vt[0]] = v
            for major, installed in sorted(by_major.items()):
                fix, why = nearest_fix(name, installed, f["ranges"], check_sonatype=sonatype.available())
                how = pin(root, name, major, fix, allow_new) if fix else None
                if how:
                    expected[(name, major)] = fix
                    notes.append(f"- {name} {installed} → {fix} ({how}): {'; '.join(f['advisories'])}")
                    changed.add(name)
                    if why:
                        unfixed[f"{name} {fix}"] = why
                elif not fix:
                    unfixed[f"{name} {installed}"] = why
        if changed:
            relock(root, changed)
            # Fail closed: a raised line must be locked at its fix and nothing
            # older, and no raised package may have vanished from the lock.
            for (name, major), fix in sorted(expected.items()):
                line = {v for v in locked_versions(root, name) if (vtuple(v) or (None,))[0] == major}
                if not line or any(vtuple(v) < vtuple(fix) for v in line):
                    sys.exit(f"[frontends] {name} {major}.x not locked at {fix} after re-lock: "
                             f"{sorted(line) or 'missing from the lock'}")
            install(root, locked=True)
    notes += [f"- {k}: not raised — {why}" for k, why in sorted(unfixed.items())]
    return notes


def build(root: Path, name: str) -> Path:
    pkg = root / "hermes_cli"
    if name == "dashboard":
        out = pkg / "web_dist"
        shutil.rmtree(out, ignore_errors=True)
        # What upstream's scripts/build/web.mjs does — type-check, then vite
        # into hermes_cli/web_dist (web/vite.config.ts outDir) — with one
        # change it has no option for: `hidden` sourcemaps. The shipped JS is
        # byte-identical to a plain build (no sourceMappingURL comment). The
        # maps list every module in the bundle — what sbom.py reads to name the
        # npm packages inside it — and are moved out so they never ship.
        run(["node", "node_modules/typescript/bin/tsc", "-b"], root / "web")
        run(["node", "node_modules/vite/bin/vite.js", "build", "--sourcemap", "hidden"], root / "web")
        if not (out / "index.html").is_file():
            sys.exit(f"[frontends] dashboard build produced no {out}/index.html")
        maps = root / ".horo-sourcemaps" / "web"
        shutil.rmtree(maps, ignore_errors=True)
        maps.mkdir(parents=True)
        for m in out.rglob("*.map"):
            dest = maps / m.relative_to(out)
            dest.parent.mkdir(parents=True, exist_ok=True)
            shutil.move(m, dest)
        return out
    # TUI: esbuild writes one self-contained ui-tui/dist/entry.js. Since v0.22
    # the compiler is scripts/build/tui.mjs; run bare, it writes the same file.
    run(["node", "scripts/build/tui.mjs"], root)
    entry = root / "ui-tui" / "dist" / "entry.js"
    if not entry.is_file():
        sys.exit(f"[frontends] TUI build produced no {entry}")
    out = pkg / "tui_dist"
    shutil.rmtree(out, ignore_errors=True)
    out.mkdir()
    shutil.copy2(entry, out / "entry.js")
    (out / "scripts").mkdir()
    for helper in TUI_HELPERS:
        shutil.copy2(entry.parent / "scripts" / helper, out / "scripts" / helper)
    # The bundle is an ES module; node decides that from the nearest
    # package.json. Upstream's Nix build ships ui-tui/package.json beside it
    # for the same reason. Only the field node reads is kept.
    (out / "package.json").write_text('{"type": "module"}\n', encoding="utf-8")
    return out


def bundled_flagged(root: Path, frontend: str, flagged: dict) -> set[str]:
    """Which of these packages are actually compiled into the built bundle.
    A dependency tree lists more than ships: tree-shaking left @nous-research/ui's
    deepmerge and sanitize-html out of the dashboard."""
    dirs = sbom.dashboard_modules(root) if frontend == "dashboard" else sbom.tui_modules(root)
    return {p for p in flagged if any(d.endswith("node_modules/" + p) for d in dirs)}


def main() -> int:
    global PNPM
    ap = argparse.ArgumentParser()
    ap.add_argument("checkout", type=Path)
    ap.add_argument("--notes", type=Path)
    args = ap.parse_args()
    root = args.checkout.resolve()

    if not (root / "pnpm-lock.yaml").is_file():
        sys.exit("[frontends] no pnpm-lock.yaml: upstream before v0.23.1 builds with npm — "
                 "use the tooling on this repository's horo-v0.23 branch")
    PNPM = pnpm_cmd(root)
    if not shutil.which(PNPM[0]) or not shutil.which("node"):
        sys.exit("[frontends] node and pnpm (or npx) are required")

    moved = drop_undici(root)
    install(root, locked=True)
    notes = ["", "## Front ends", "",
             "The dashboard and the terminal UI are prebuilt into the wheel; the target "
             "machine does not run a JavaScript package manager for them. A front end whose "
             "dependencies still carry an advisory after raising them is left out. "
             "`hermes --tui` and the dashboard's Chat tab, which runs it, need Node 26: "
             "set HERMES_NODE to its `node` binary.", ""]
    bumped = moved + bump(root)
    if bumped:
        notes += ["Raised npm packages:", *bumped, ""]

    bundled = []
    remaining = audit(root)
    for name, (ws, dirname) in FRONTENDS.items():
        shutil.rmtree(root / "hermes_cli" / dirname, ignore_errors=True)
        out = build(root, name)
        inside = bundled_flagged(root, name, remaining)
        if inside:
            shutil.rmtree(out, ignore_errors=True)
            print(f"[frontends] SKIP {name}: advisories in the bundle")
            notes.append(f"- **{name}: not included.** Its bundle contains packages with advisories:")
            notes += [f"  - {p} {', '.join(remaining[p]['installed'])}: {'; '.join(remaining[p]['advisories'])}"
                      for p in sorted(inside)]
            continue
        size = sum(f.stat().st_size for f in out.rglob("*") if f.is_file()) / 1e6
        print(f"[frontends] ok   {name} → hermes_cli/{dirname} ({size:.1f} MB)")
        notes.append(f"- {name}: included (no package in its bundle has a pnpm audit advisory)")
        if remaining:
            notes.append(f"  - in its dependency tree but not in the bundle, so not in the wheel: "
                         f"{', '.join(f'{p} ' + '/'.join(f['installed']) for p, f in sorted(remaining.items()))}")
        bundled.append(name)

    # Build and test tools left unfixed: reported — they are not in the wheel.
    tools = {p: f for p, f in audit(root, dev=True).items() if p not in remaining}
    notes.append("- build and test tools (not in the wheel): " + (
        "no advisories" if not tools else "advisories remain in " + ", ".join(
            f"{p} {', '.join(f['installed'])}" for p, f in sorted(tools.items()))))

    meta_path = root / "horo-build.json"
    meta = json.loads(meta_path.read_text(encoding="utf-8")) if meta_path.is_file() else {}
    meta["frontends"] = bundled
    meta_path.write_text(json.dumps(meta) + "\n", encoding="utf-8")

    print("\n".join(notes))
    if args.notes:
        with args.notes.open("a", encoding="utf-8") as f:
            f.write("\n".join(notes) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
