# Changelog

## v0.1.0

- Initial release: offline differential tester for Kyverno legacy
  `ClusterPolicy` (1.19.2 CLI) vs CEL `ValidatingPolicy` (1.20.0 CLI).
- Pinned public corpus: 117 `kyverno/policies` release-1.19 pairs + 17 Giant
  Swarm `kyverno-policies` rendered pairs.
- Boundary resource generator from match blocks/field paths (missing fields,
  boundary values, init/ephemeral containers, workload kinds).
- Greedy 1-minimal repro shrinker with 2/2 pinned-CLI repetition and
  `kyverno test`-compatible case export.
- CLI (`policytwin`), JSON/CSV/Markdown reports, and automated gate check.
- Gate result: `gate_passed: true`; 14 minimized differences across 10 distinct
  public pairs, cited AppArmor and missing-field error reproduced.
