# AGENTS.md — policytwin

## Commands

- `uv sync --dev` — install Python 3.12 env + dev deps.
- `uv run python experiments/setup_clis.py` — download/verify pinned Kyverno
  CLIs (1.19.2 legacy, 1.20.0 CEL) into ignored `.runtime/bin/`.
- `uv run pytest` — offline + live tests (live tests need `.runtime` CLIs).
- `uv run ruff check .` — lint.
- `uv run python experiments/run_experiment.py` — regenerate all checked-in
  reports/cases (~100s, 8 CPU workers, no cluster).
- `uv run python experiments/check_gate.py` — recompute `reports/gate.json`
  from reports + live binary/hash + `kyverno test` checks; exits non-zero if
  gate fails.
- `uv run python experiments/build_corpus.py` — regenerate `policies/` from
  local pinned clones under `.runtime/` (`kpolicies-119`, `gs-main`) + `helm`.

## Layout

- `GATE.md` — pre-registered criteria; do not weaken.
- `src/policytwin/` — corpus loader, resource generator, runner, minimizer,
  exporter, CLI.
- `experiments/` — reproducible scripts (gate check included).
- `policies/` — frozen public policy pairs + `corpus.json` provenance.
- `cases/` — generated `kyverno test`-compatible minimized repros.
- `reports/` — generated JSON/CSV/Markdown evidence; `gate.json` is written by
  `check_gate.py`.
- `tests/` — pytest; live tests marked `live` and require `.runtime` CLIs.

## State and gotchas

- `.runtime/` is ignored; never commit binaries, archives, clones, or venvs.
- Never hand-edit generated report numbers or `cases/`; run
  `experiments/run_experiment.py`, then `experiments/check_gate.py`.
- Gate check requires the pinned binaries under `.runtime/bin/k119` and
  `.runtime/bin/k120`; it runs live `kyverno test` on all exported cases.
- No cluster, timers, services, ports, or paid APIs are used.
- Gate result determines release: do not create/push/tag if `gate_passed` is
  false.
- Frozen corpus policies are Apache-2.0 snapshots; see `policies/NOTICE.md`.
