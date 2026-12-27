# Pre-registered gate — policytwin

Copied verbatim from the parent prompt before building (2026-12-27). Do not weaken.

- S1: pins real Kyverno 1.19 legacy CLI and a real 1.20+ CEL-capable CLI (download release binaries into ignored .runtime, record versions) and evaluates validation rules locally offline.
- S2: generates boundary resources from policy match blocks/field paths (missing fields, boundary values, init containers, workload kinds) for >=40 public/corpus policy pairs; evaluates both legacy and CEL forms.
- S3: rediscovers the cited AppArmor decision difference and missing-field error where reproducible (honestly state actual), and finds >=5 concrete minimized decision differences across real public policy pairs, each repeated 2/2 with pinned CLIs.
- S4: emits kyverno test-compatible cases/minimal YAML repros, CLI + checked-in JSON/CSV/Markdown reports + tests.
- Kill: <3 real decision differences across 50 policy pairs; or pinned CLIs cannot evaluate both forms; or Kyverno ships an equivalent tool (documented).
No external adoption/maintainer criterion allowed. Add experiments/check_gate.py emitting reports/gate.json. Iterate genuinely; if gate fails, DO NOT create/push a GitHub repo, DO NOT tag/release — report NOT RELEASED with observed values. Only if gate_passed true and no kill triggered: create openbenchwork/policytwin public repo, tests/docs/packaging/CI green, tag/release v0.1.0, report gate.json + repo/release/CI URLs + findings/limitations. No cluster required; CPU-only, bounded memory.

## Automated check

`uv run python experiments/check_gate.py` reads checked-in evidence and emits
`reports/gate.json` with per-criterion observed values and thresholds. It is
also run in tests/CI.
