# Checking an air-gapped mirror

`probe.py` finds out, on the air-gapped machine itself, which horo-next
dependencies the enterprise package mirror will serve — and what each refusal
costs.

It needs only Python and pip. It installs nothing and changes nothing; it asks
pip to download each package separately and records the result, so one run
gives the complete list instead of stopping at the first failure.

## What to bring

From the horo-next GitHub release for the version you want, for example 0.21.5:

| File | Purpose |
|---|---|
| `probe.py` | the script |
| `requirements-0.21.5.txt` | core dependencies — what `pip install horo-next` needs |
| `requirements-0.21.5-all-extras.txt` | every optional feature's dependencies |
| `extras-map-0.21.5.json` | which features need each package |

## Running it

Core first. If this fails, horo-next cannot be installed at all:

```bash
python3 probe.py requirements-0.21.5.txt --map extras-map-0.21.5.json
```

Then the optional features:

```bash
python3 probe.py requirements-0.21.5-all-extras.txt --map extras-map-0.21.5.json
```

Before a version has been published, add `--no-self`: the script otherwise
also checks `horo-next` itself, which no mirror can have yet, and would report
that horo-next cannot be installed.

pip uses this machine's configuration (`pip.conf`, `PIP_INDEX_URL`,
certificates, proxy). To point at a mirror explicitly, add
`--index-url https://mirror.example/simple`.

To keep everything that downloaded — a ready-made wheelhouse for machines with
no mirror access — add `--dest wheelhouse`.

## Before running Hermes there

Hermes can install a missing optional package the first time a feature needs
it. On an air-gapped machine, turn that off so nothing is fetched at runtime:

```yaml
# ~/.hermes/config.yaml
security:
  allow_lazy_installs: false
```

or set `HERMES_DISABLE_LAZY_INSTALLS=1` in the service's environment.

Install what the site uses up front:

```bash
pip install "horo-next[web,mcp,acp,mattermost]"
```

### From horo-next 0.23

- **Browser automation** (`browser_exec`) drives a Chromium. Upstream downloads
  one on first use; here, point it at the one the site provides:

  ```yaml
  browser:
    executable_path: /usr/bin/chromium
  ```

  The engine, browser-harness, ships inside the wheel with its telemetry and
  update check switched off.
- **One gateway per OS user.** The CLI and dashboard attach to a gateway,
  starting one in the background if none runs. Its rendezvous records live in
  `~/.local/state/hermes/` (`HERMES_GATEWAY_LOCK_DIR` moves them).
- **SQLite 3.51.3 or newer** (or 3.50.7 / 3.44.6) lets Hermes use WAL; with an
  older one it logs a warning and falls back to a slower journal mode. Check
  with `python3 -c "import sqlite3; print(sqlite3.sqlite_version)"`.
- **Default plugins** (from 1.0): upstream installs catalog plugins Nous marks
  as default (such as the Hermes Mobile connector) from GitHub. With
  `allow_lazy_installs: false` (above) nothing is fetched.
- **No terminal UI.** `hermes --tui` and the dashboard's Chat tab (which runs
  it) are not shipped; `hermes` starts the classic CLI. node is not needed.

## Reading the result

| Status | Meaning |
|---|---|
| `ok` | a wheel is available |
| `skipped` | does not apply to this OS or Python (environment marker) |
| `sdist-only` | only source is available; installing needs a compiler |
| `sdist-unbuildable` | only source is available, and it fails to build on this Python |
| `blocked` | the mirror refused it (HTTP 403 — usually a security policy) |
| `missing` | not on the mirror, or not in the requested version |

For a missing package the script lists the versions the mirror does have, which
shows whether a different version would be accepted.

The summary at the end states plainly whether horo-next installs, and which
features would be unavailable.

`airgap-probe-report.json` is written next to the requirements file. Bring it
back for analysis; user names and passwords in index URLs are removed from it.

Exit status: `0` all available, `1` something unavailable, `2` mirror unreachable.
