# horo-next

An **unofficial** PyPI distribution of [Hermes Agent](https://github.com/NousResearch/hermes-agent) by Nous Research.

Upstream no longer publishes Hermes Agent to PyPI. horo-next rebuilds each upstream release as a pip-installable wheel. It is not affiliated with, endorsed by, or sponsored by Nous Research.

```bash
pip install horo-next
hermes
```

The command is `hermes` and the data directory is `~/.hermes`, as upstream. Do not install horo-next and `hermes-agent` into the same environment: both provide the same top-level modules.

## What differs from upstream

Packaging only. Product behaviour is upstream's.

- Bundled skills and locales are packaged inside the wheel.
- The web dashboard is prebuilt into the wheel, so it never runs `npm` on your machine. `hermes dashboard` needs `pip install "horo-next[web]"`. The terminal UI is prebuilt too, since 1.1.1.1: `hermes --tui` and the dashboard's Chat tab need Node 26, which is not included — set `HERMES_NODE` to its `node` binary, or Hermes looks for a copy it manages itself and may try to download one. From 0.23 to 1.1.1 the terminal UI is not shipped. The classic CLI (`hermes`) needs no Node.
- `hermes update` points to `pip install -U horo-next`.
- Direct dependencies with a published vulnerability fix are raised to the fixed version. Each release notes which.
- Python 3.11 is kept supported; the upper bound follows each upstream release.
- Dependencies only available from a URL (not on PyPI) are left out and must be installed separately.
- Only the extras that work on an air-gapped network are provided: `web`, `mcp`, `acp`, `cron`, `pty`, `uvloop`, and a new `mattermost`. Extras for cloud services and public messaging platforms are not.
- From 0.23: version and update ownership come from an install stamp inside the package, as upstream's other packagers do; Python 3.11–3.13 stay supported although upstream now runs only on 3.14; and browser-harness, the browser automation engine, ships inside the wheel (its exact `pillow` pin can conflict under pip with Pillow security fixes), with its telemetry and PyPI update check switched off.
- From 1.0: built from upstream's pnpm workspace; the wheel and its contents are packaged as before.

## Security review

Each release is checked to carry no known vulnerability (OSV) in any dependency. The wheel contains a CycloneDX SBOM (`.dist-info/sboms/`) naming every Python dependency and every npm package compiled into the dashboard and TUI, and the license texts of the latter. The GitHub release attaches the same SBOM, the audit report and a hashed requirements file. See [SECURITY.md](https://github.com/iscodesnippet2/horo-next/blob/horo/SECURITY.md).

## Versions

`horo-next X.Y.Z` is built from upstream `Hermes Agent vX.Y.Z`. A packaging-only fix on the same upstream release is published as `X.Y.Z.postN`.

## Offline installation

Each release attaches `requirements-X.Y.Z.txt`, the full resolved dependency set. On a machine with internet access:

```bash
pip download horo-next==X.Y.Z -d wheelhouse
```

Then on the offline machine:

```bash
pip install --no-index --find-links wheelhouse horo-next
```

## License

MIT. Hermes Agent is copyright Nous Research; bundled skills carry their own licenses.
