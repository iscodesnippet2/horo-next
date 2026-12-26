"""Install a built horo-next wheel into a clean venv and check it actually works.

    python overlay/verify_wheel.py <wheel> <python-version> <expected-version> [frontends]

`frontends` is the comma-separated list build_frontends.py bundled (from
horo-build.json; default "dashboard,tui"). Each listed one must work; each
unlisted one must be absent — it was left out for carrying an advisory.

Every check here guards a failure that a successful build and upload would not
reveal. The wheel can be accepted by PyPI and install without error while:
skills are absent, dependencies are missing on some Pythons, the version reads
"unknown", `hermes update` damages the install, or a source checkout in the home
directory is reported as this install. Each of those was found by installing
into a clean venv — none by building.

Runs outside the source tree with a throwaway HERMES_HOME, so nothing resolves
to the checkout and nothing touches a real ~/.hermes.
"""
from __future__ import annotations

import fcntl
import http.server
import json
import os
import pty
import re
import select
import shutil
import signal
import socket
import struct
import subprocess
import sys
import tempfile
import termios
import threading
import time
import urllib.request
import zipfile
from pathlib import Path

WHEEL, PYV, EXPECTED = Path(sys.argv[1]).resolve(), sys.argv[2], sys.argv[3]
FRONTENDS = set(filter(None, (sys.argv[4] if len(sys.argv) > 4 else "dashboard,tui").split(",")))

failures: list[str] = []


def check(cond: bool, label: str, detail: str = "") -> None:
    print(f"  {'ok  ' if cond else 'FAIL'} {label}{(' — ' + detail) if detail else ''}")
    if not cond:
        failures.append(label)


REPLY = "PONG7391OK"


class Model(http.server.BaseHTTPRequestHandler):
    """An OpenAI-compatible endpoint that answers REPLY to everything."""
    asked: list[str] = []

    def log_message(self, *args):
        pass

    def send(self, kind: str, body: bytes) -> None:
        self.send_response(200)
        self.send_header("Content-Type", kind)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        self.send("application/json", json.dumps(
            {"object": "list", "data": [{"id": "test-model", "object": "model", "context_length": 200000}]}).encode())

    def do_POST(self):
        text = self.rfile.read(int(self.headers.get("Content-Length") or 0)).decode()
        Model.asked.append(text)
        base = {"id": "x", "created": 1, "model": "test-model"}
        if not json.loads(text or "{}").get("stream"):
            return self.send("application/json", json.dumps({
                **base, "object": "chat.completion",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": REPLY}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 1, "completion_tokens": 1, "total_tokens": 2}}).encode())
        chunks = [json.dumps({**base, "object": "chat.completion.chunk",
                              "choices": [{"index": 0, "delta": delta, "finish_reason": end}]})
                  for delta, end in (({"role": "assistant", "content": REPLY}, None), ({}, "stop"))]
        self.send("text/event-stream", "".join(f"data: {c}\n\n" for c in [*chunks, "[DONE]"]).encode())


def tui_chat(hermes: Path, tmp: Path, env: dict) -> tuple[bool, str]:
    """Run `hermes --tui` in a pseudo-terminal, send one message, wait for the reply."""
    node = shutil.which("node")
    if not node:
        return False, "no node on PATH to run it with"
    home = tmp / "tui-home"
    home.mkdir()
    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Model)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    (home / "config.yaml").write_text(json.dumps({  # JSON is YAML
        "model": {"provider": "custom", "default": "test-model", "api_key": "x",
                  "base_url": f"http://127.0.0.1:{server.server_port}/v1"},
        # The first-run question, answered "No thanks".
        "telemetry": {"shared_metrics": {"enabled": False, "send": False, "offer_version": 2}}}))
    env = {**env, "HERMES_HOME": str(home), "HERMES_NODE": node, "TERM": "xterm-256color",
           "HERMES_GATEWAY_LOCK_DIR": str(tmp / "tui-locks"), "XDG_STATE_HOME": str(tmp / "tui-state")}
    env.pop("NO_COLOR", None)
    pid, fd = pty.fork()
    if pid == 0:
        os.chdir(home)
        os.execve(str(hermes), [str(hermes), "--tui"], env)
    fcntl.ioctl(fd, termios.TIOCSWINSZ, struct.pack("HHHH", 45, 120, 0, 0))
    out, message, sent_at, start = b"", "say pong", 0.0, time.time()
    try:
        while time.time() - start < 150:
            if select.select([fd], [], [], 0.2)[0]:
                try:
                    data = os.read(fd, 65536)
                except OSError:
                    break
                out += data
                # It asks the terminal what it is and reads no keys until answered.
                if b"\x1b[c" in data:
                    os.write(fd, b"\x1b[?62;22c")
                if b"\x1b[>0q" in data:
                    os.write(fd, b"\x1bP>|xterm(390)\x1b\\")
            # The session line is drawn once the gateway answered.
            if not sent_at and b"Session: " in out:
                time.sleep(3)
                for key in message:
                    os.write(fd, key.encode())
                    time.sleep(0.05)
                time.sleep(0.5)
                os.write(fd, b"\r")
                sent_at = time.time()
            if REPLY.encode() in out:
                break
    finally:
        try:
            os.killpg(pid, signal.SIGTERM)
        except ProcessLookupError:
            pass
        server.shutdown()
    asked = any(message in text for text in Model.asked)
    if REPLY.encode() in out and asked:
        return True, f"reply after {time.time() - start:.0f}s"
    shown = re.sub(rb"\x1b(\[[0-9;?<>=]*[ -/]*[@-~]|\][^\x07\x1b]*(\x07|\x1b\\)|.)", b" ", out).decode("utf-8", "replace")
    return False, (f"gateway {'reached' if sent_at else 'not reached'}, message "
                   f"{'sent to the model' if asked else 'not sent'}: {' '.join(shown.split())[-400:]}")


with tempfile.TemporaryDirectory() as tmp:
    tmp = Path(tmp)
    venv, home, cwd = tmp / "venv", tmp / "home", tmp / "elsewhere"
    home.mkdir(); cwd.mkdir()
    env = {**os.environ, "HERMES_HOME": str(home), "VIRTUAL_ENV": str(venv), "NO_COLOR": "1",
           # Since v0.22 one gateway and one web backend serve each OS user, found
           # through records outside HERMES_HOME (~/.local/state/hermes). Without
           # this the test attaches to, or is refused by, Hermes the user runs.
           "HERMES_GATEWAY_LOCK_DIR": str(tmp / "host-state"), "XDG_STATE_HOME": str(tmp / "state")}
    env.pop("PYTHONPATH", None)
    # On macOS a gateway is started through launchd, in the account of whoever
    # runs this. Refused here, it starts as a plain child, stopped at the end.
    stubs = tmp / "stubs"
    stubs.mkdir()
    (stubs / "launchctl").write_text("#!/bin/sh\nexit 125\n")
    (stubs / "launchctl").chmod(0o755)
    env["PATH"] = f"{stubs}{os.pathsep}{env['PATH']}"

    def run(*cmd, **kw):
        return subprocess.run(cmd, cwd=cwd, env=env, capture_output=True, text=True, timeout=600, **kw)

    print(f"[verify] Python {PYV}")

    # What a security review system reads from the wheel itself.
    with zipfile.ZipFile(WHEEL) as z:
        names = z.namelist()
        di = next(n.split("/")[0] for n in names if n.endswith(".dist-info/METADATA"))
        metadata = z.read(f"{di}/METADATA").decode()
        sbom_names = [n for n in names if n.startswith(f"{di}/sboms/") and n.endswith(".cdx.json")]
        bom = json.loads(z.read(sbom_names[0])) if sbom_names else {}
        notices = z.read(f"{di}/licenses/THIRD_PARTY_LICENSES").decode() \
            if f"{di}/licenses/THIRD_PARTY_LICENSES" in names else ""
    check("Project-URL: Source" in metadata, "metadata links to the source repository")
    check(bool(bom) and bom.get("bomFormat") == "CycloneDX", "CycloneDX SBOM embedded (PEP 770)",
          ", ".join(sbom_names) or "none")
    if bom:
        comp = bom["metadata"]["component"]
        check(comp.get("purl") == f"pkg:pypi/horo-next@{EXPECTED}", "SBOM describes this release", comp.get("purl", ""))
        npm = [c for c in bom.get("components", []) if c.get("purl", "").startswith("pkg:npm/")]
        bundled = {p["value"] for c in npm for p in c.get("properties", []) if p["name"] == "horo:bundled-in"}
        check(bundled == FRONTENDS, "SBOM lists npm packages for exactly the bundled front ends",
              f"{len(npm)} npm components in {sorted(bundled)}")
        check(all(c.get("licenses") for c in npm), "every bundled npm package has a license in the SBOM")
        missing = [c["name"] for c in npm if f"{c['name']}@{c['version']}" not in notices]
        check(not missing, "third-party notices cover every bundled npm package",
              f"missing: {missing[:5]}" if missing else f"{len(npm)} entries")
    check(not [n for n in names if n.endswith(".map")], "no sourcemaps in the wheel")
    r = run("uv", "venv", "--python", PYV, str(venv))
    if r.returncode:
        sys.exit(f"[verify] cannot create a {PYV} venv:\n{r.stderr[-800:]}")
    r = run("uv", "pip", "install", str(WHEEL))
    check(r.returncode == 0, "wheel installs", r.stderr[-400:] if r.returncode else "")
    if r.returncode:
        sys.exit(1)

    py, hermes = venv / "bin" / "python", venv / "bin" / "hermes"

    probe = r'''
import json, re, importlib.metadata as md
from pathlib import Path
out = {}
dist = md.distribution("horo-next")
out["name"], out["version"] = dist.metadata["Name"], dist.version
reqs = dist.requires or []
out["url_reqs"] = [r for r in reqs if re.search(r"@\s*(git\+|https?://)", r)]
out["upstream_reqs"] = [r for r in reqs if re.match(r"hermes[-_]agent\b", r, re.I)]
out["license"] = any("licenses/LICENSE" in str(f) for f in (dist.files or []))
try:
    md.distribution("hermes-agent"); out["upstream_installed"] = True
except md.PackageNotFoundError:
    out["upstream_installed"] = False
import hermes_cli, hermes_constants as hc
out["module_version"] = hermes_cli.__version__
base = Path(hc.__file__).parent
for key, fn in (("skills", hc.get_bundled_skills_dir), ("optional", hc.get_optional_skills_dir)):
    d = fn(base / ("skills" if key == "skills" else "optional-skills"))
    out[key] = [str(d), d.is_dir(), sum(1 for _ in d.rglob("SKILL.md")) if d.is_dir() else 0]
import agent.i18n as i18n
locdir = next((getattr(i18n, n)() for n in dir(i18n)
               if "locale" in n.lower() and "dir" in n.lower() and callable(getattr(i18n, n))), None)
out["locales"] = len(list(Path(locdir).glob("*"))) if locdir and Path(locdir).is_dir() else 0
from tools.skills_sync import sync_skills
out["synced"] = len((sync_skills(quiet=True) or {}).get("copied", []))
from hermes_cli import banner
fake = Path(__import__("os").environ["HERMES_HOME"]) / "hermes-agent" / ".git"
fake.mkdir(parents=True)
out["adopted_home_checkout"] = str(banner._resolve_repo_dir())
out["web_dist"] = (Path(hermes_cli.__file__).parent / "web_dist" / "index.html").is_file()
from hermes_cli.main_tui_launch import _find_bundled_tui
out["tui"] = str(_find_bundled_tui())
try:
    # Vendored browser-harness (v0.23+): browser_exec's engine, from the wheel.
    import browser_harness.helpers, browser_harness.telemetry as bt
    from tools.browser_use_cli import browser_exec_available
    out["bh"] = [Path(browser_harness.__file__).parent.parent == base, browser_exec_available(), bt.is_enabled()]
    # Run reports and feedback (harness 0.1.14+) must be blocked by the same switch,
    # also with Hermes's ANONYMIZED_TELEMETRY=false out of the picture.
    try:
        from browser_harness import report
        out["bh"][2] = out["bh"][2] or report._blocked() is None
    except ImportError:
        pass
except ImportError as e:
    out["bh"] = repr(e)
print("JSON" + json.dumps(out))
'''
    r = run(str(py), "-c", probe)
    data = {}
    for line in r.stdout.splitlines():
        if line.startswith("JSON"):
            data = json.loads(line[4:])
    check(bool(data), "package imports and resolves its assets", r.stderr[-600:] if not data else "")
    if data:
        check(data["name"] == "horo-next", "distribution name", data["name"])
        check(data["version"] == EXPECTED, "distribution version", data["version"])
        check(data["module_version"] == EXPECTED, "hermes_cli.__version__", data["module_version"])
        check(not data["url_reqs"], "no URL requirements", str(data["url_reqs"]))
        check(not data["upstream_reqs"], "no requirement on the upstream distribution", str(data["upstream_reqs"]))
        check(not data["upstream_installed"], "upstream hermes-agent was not pulled in")
        check(data["license"], "MIT license shipped in dist-info")
        check(data["skills"][1] and data["skills"][2] > 0 and "_bundled" in data["skills"][0],
              "bundled skills resolve from the wheel", f"{data['skills'][2]} SKILL.md")
        check(data["optional"][1] and data["optional"][2] > 0, "optional skills resolve",
              f"{data['optional'][2]} SKILL.md")
        check(data["locales"] > 0, "locales resolve", f"{data['locales']} files")
        check(data["synced"] > 0, "bundled skills sync into HERMES_HOME", f"{data['synced']} copied")
        check(data["adopted_home_checkout"] == "None",
              "a git checkout in HERMES_HOME is not adopted as this install",
              data["adopted_home_checkout"])
        if "dashboard" in FRONTENDS:
            check(data["web_dist"], "prebuilt dashboard ships in the wheel")
        else:
            check(not data["web_dist"], "dashboard left out is absent")
        if "tui" in FRONTENDS:
            check(data["tui"].endswith("tui_dist/entry.js"), "prebuilt TUI resolves from the wheel", data["tui"])
        else:
            check(data["tui"] == "None", "TUI left out is absent", data["tui"])
        if any(n.startswith("browser_harness/") for n in names):
            check(data["bh"] == [True, True, False], "vendored browser-harness: imports from the wheel, "
                  "browser_exec available, telemetry off", str(data["bh"]))
        if "tui" in FRONTENDS and data["tui"] != "None" and shutil.which("node"):
            r = run("node", "--check", data["tui"])
            check(r.returncode == 0, "TUI bundle parses under node", r.stderr[-200:])

    r = run(str(hermes), "--version")
    check(r.returncode == 0 and EXPECTED in r.stdout, "`hermes --version`", r.stdout.strip().splitlines()[0] if r.stdout else r.stderr[-200:])

    # Upstream's update takes a HERMES_HOME backup before anything else; that is
    # the side effect being guarded. Log files are excluded because every full
    # CLI start opens agent.log/errors.log, whichever subcommand runs — they say
    # nothing about what update did. Since v1.0 every command also lays out the
    # HERMES_HOME skeleton (SOUL.md, cron/, hooks/, caches) first; it is laid out
    # here before measuring. Anything else new is a failure.
    def state(root: Path) -> set[str]:
        return {str(p.relative_to(root)) for p in root.rglob("*")
                if p.suffix != ".log" and "logs" not in p.relative_to(root).parts}

    run(str(py), "-c", "from hermes_cli.config import ensure_hermes_home; ensure_hermes_home()")
    before = state(home)
    r = run(str(hermes), "update")
    after = state(home)
    check(r.returncode == 0 and "pip install -U horo-next" in r.stdout,
          "`hermes update` points to pip", r.stdout.strip().splitlines()[-1] if r.stdout else "")
    check(after == before, "`hermes update` takes no backup and changes no state",
          f"new: {sorted(after - before)[:5]}")

    r = run(str(hermes), "skills", "list")
    builtin = next((ln for ln in r.stdout.splitlines() if "builtin" in ln and "enabled" in ln), "")
    check("0 builtin" not in builtin and builtin != "", "`hermes skills list` shows builtin skills", builtin.strip())

    # Since v0.23 a plugin selection goes through PM, which syncs from the
    # checkout's uv.lock; from a wheel every enable failed. disk-cleanup is a
    # bundled plugin that ships disabled and needs nothing to load.
    def plugin_row(name: str) -> str:
        r = run(str(hermes), "plugins", "list")
        return next((ln for ln in r.stdout.splitlines() if name in ln), "")

    r = run(str(hermes), "plugins", "enable", "disk-cleanup")
    row = plugin_row("disk-cleanup")
    check(r.returncode == 0 and "enabled" in row and "not enabled" not in row,
          "`hermes plugins enable` writes the selection", (r.stdout + r.stderr).strip()[-300:])
    r = run(str(hermes), "plugins", "disable", "disk-cleanup")
    check(r.returncode == 0 and "disabled" in plugin_row("disk-cleanup"),
          "`hermes plugins disable` writes the selection", (r.stdout + r.stderr).strip()[-300:])

    # Mattermost is the air-gapped site's messaging platform. Upstream ships
    # its one dependency only inside extras horo-next drops.
    r = run("uv", "pip", "install", f"{WHEEL}[mattermost]")
    check(r.returncode == 0, "[mattermost] extra installs", r.stderr[-300:] if r.returncode else "")
    r = run(str(py), "-c", """
from hermes_cli.plugins import discover_plugins
discover_plugins()
from gateway.platform_registry import platform_registry as reg
e = reg.get("mattermost")
print("MM", bool(e and e.check_fn()))
""")
    check("MM True" in r.stdout, "Mattermost adapter registers and its requirements are met",
          r.stderr[-300:] if "MM True" not in r.stdout else "")

    # The TUI drawing its screen proves nothing: without the helper scripts
    # beside entry.js it does, and never reaches its gateway. So: one message,
    # typed into a terminal, answered by a stand-in model server.
    if "tui" in FRONTENDS:
        ok, detail = tui_chat(hermes, tmp, env)
        check(ok, "`hermes --tui` holds a conversation", detail)

    # From a source checkout `hermes dashboard` builds the front end with npm
    # first; from a wheel there is no source, so without the prebuilt copy it
    # exits. Started for real and fetched, with the [web] extra a user installs.
    if "dashboard" not in FRONTENDS:
        print("  skip `hermes dashboard` — not bundled in this release")
    else:
        r = run("uv", "pip", "install", f"{WHEEL}[web]")
        check(r.returncode == 0, "[web] extra installs", r.stderr[-300:] if r.returncode else "")
        # A mounted plugin API the dashboard does not recognize is mounted again on
        # every unknown path, without end (fastapi's route entries changed).
        r = run(str(py), "-c", """
from fastapi import FastAPI
from hermes_cli import web_server as w, web_server_dashboard as d
app, seen = FastAPI(), {}
for p in w._get_dashboard_plugins():
    if p.get("source") == "bundled" and d._mount_one_plugin_api(app, p, {p["name"]}, set()):
        seen[p["name"]] = d._plugin_api_mounted(app, p["name"])
print("mounted:", seen)
raise SystemExit(not (seen and all(seen.values())))
""")
        check(r.returncode == 0, "mounted dashboard plugin APIs are recognized", (r.stdout or r.stderr).strip()[-300:])
        with socket.socket() as s:
            s.bind(("127.0.0.1", 0)); port = s.getsockname()[1]
        log = tmp / "dashboard.log"
        # Own session so the server and anything it spawns are stopped together.
        # Not `hermes dashboard --stop`: that stops every Hermes web server on the
        # machine, not just this one.
        proc = subprocess.Popen([str(hermes), "dashboard", "--port", str(port), "--no-open"],
                                cwd=cwd, env=env, stdout=log.open("w"), stderr=subprocess.STDOUT,
                                start_new_session=True)
        page = asset = ""
        try:
            for _ in range(120):
                if proc.poll() is not None:
                    break
                try:
                    page = urllib.request.urlopen(f"http://127.0.0.1:{port}/", timeout=2).read().decode()
                    break
                except OSError:
                    time.sleep(0.5)
            js = re.search(r'src="(/assets/[^"]+\.js)"', page)
            if js:
                asset = str(urllib.request.urlopen(f"http://127.0.0.1:{port}{js.group(1)}", timeout=5).status)
        finally:
            if proc.poll() is None:
                os.killpg(proc.pid, signal.SIGTERM)
                try:
                    proc.wait(timeout=10)
                except subprocess.TimeoutExpired:
                    os.killpg(proc.pid, signal.SIGKILL)
        check("<title>" in page and asset == "200", "`hermes dashboard` serves the UI without npm",
              f"script {asset or 'not loaded'}" if page else log.read_text()[-300:])

    # Since v1.0 CLI starts spawn detached children in their own session (the
    # default-plugin installer, a background gateway) that outlive the command
    # and keep writing under HERMES_HOME. Stop whatever still runs from this
    # test's directory — only processes whose command line names it — so the
    # directory can be removed.
    for sig in ("TERM", "KILL"):
        if subprocess.run(["pkill", f"-{sig}", "-f", str(tmp)]).returncode != 0:
            break
        time.sleep(3)

if failures:
    sys.exit(f"[verify] Python {PYV}: {len(failures)} check(s) failed")
print(f"[verify] Python {PYV}: all checks passed")
