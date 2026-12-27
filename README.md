# policytwin

**Find resources that Kyverno's legacy `ClusterPolicy` and its CEL `ValidatingPolicy`
replacement judge differently — offline, with pinned real CLIs.**

Kyverno 1.20 removes legacy `ClusterPolicy`; CEL rewrites can silently allow
resources that the old policy denied (or vice-versa). `policytwin` generates
boundary resources from policy match blocks and field paths, evaluates both
policy forms locally with pinned Kyverno CLIs, minimizes each difference to a
small YAML repro, and exports `kyverno test`-compatible cases.

No cluster, no API server, no paid services — CPU-only and offline once the
pinned binaries are downloaded into ignored `.runtime/`.

## Gate result (pre-registered)

Pre-registered criteria live in [`GATE.md`](GATE.md); the automated check is
[`experiments/check_gate.py`](experiments/check_gate.py) and its full output is
[`reports/gate.json`](reports/gate.json).

**Result: `gate_passed: true`** (`all_success_passed: true`,
`kill_triggered: false`).

| id | criterion (short) | observed | passed |
|---|---|---|---|
| S1 | Pin real Kyverno 1.19 legacy CLI + 1.20+ CEL CLI, evaluate offline | legacy `1.19.2`, CEL `1.20.0`; binary sha256/versions match pins; 133 pairs / 4254 resources evaluated offline | ✅ |
| S2 | Boundary resources from match blocks/field paths for >=40 pairs; both forms | 133 pairs both forms OK; 4254 resources; pairs with `missing_fields`=133, `boundary_values`=112, `init_containers`=99, `workload_kinds`=92; all four=92 | ✅ |
| S3 | Rediscover cited AppArmor difference + missing-field error; >=5 minimized diffs repeated 2/2 | AppArmor reproduced (`allow` vs `deny`); missing-field error reproduced (`allow` vs `error: no such key: volumeMounts`); 14 minimized diffs across 10 distinct public pairs, all 2/2 consistent | ✅ |
| S4 | `kyverno test`-compatible cases, minimal YAML, CLI, JSON/CSV/MD reports, tests | 14 exported cases, all 14 legacy + 14 CEL live `kyverno test` pass; 9 JSON/CSV/MD reports; CLI `--help` works; 39 tests | ✅ |

Kill criteria: K1 `<3` differences across 50 pairs → **not triggered**
(133 pairs evaluated both forms, 62 raw differing pairs, 14 minimized
differences); K2 pinned CLIs cannot evaluate both forms → **not triggered**;
K3 Kyverno ships an equivalent tool → **not triggered** (bounded review in
[`reports/prior_art_check.json`](reports/prior_art_check.json), documented
below).

## Snapshot findings

- **Corpus**: 134 pinned public policy pairs — 117 `kyverno/policies`
  `release-1.19` legacy `ClusterPolicy` ↔ `ValidatingPolicy` pairs (same
  commit) and 17 Giant Swarm `kyverno-policies` pairs rendered from pinned main
  with `policyType=ClusterPolicy` vs `policyType=ValidatingPolicy`.
- **Coverage**: 133/134 pairs evaluated with both forms (one legacy policy,
  `check-hpa-exists`, crashes the 1.19 CLI; excluded from valid-pair counts).
  4254 generated boundary resources; 92 pairs include all four boundary
  categories.
- **Raw differences**: 62 / 133 evaluated pairs show at least one decision
  difference (`385` differing resource observations). Many are deliberate
  migration gaps or offline-context artifacts; see limitations.
- **Cited reproduction**:
  - Giant Swarm PR #505 AppArmor gap: Pod annotation
    `container.apparmor.security.beta.kubernetes.io/app: localhost/foo` →
    legacy **allow**, CEL **deny** (CEL compares `localhost/*` literally;
    legacy pattern treats it as a prefix wildcard). 2/2 consistent.
  - Missing-field CEL error: `ensure-readonly-hostpath`, Pod with a hostPath
    volume and a container that omits `volumeMounts` → legacy **allow**, CEL
    **error: no such key: volumeMounts** (`.orValue([])` on a non-optional
    field). 2/2 consistent.
- **Minimized differences** (all 2/2 consistent, each exported as a passing
  `kyverno test` case under [`cases/`](cases)):
  - `restrict-apparmor-profiles`: 4 cases (annotation `localhost/foo`, empty
    annotation, pod/container `appArmorProfile.type: Unconfined`).
  - `ensure-readonly-hostpath`: 2 cases (missing `volumeMounts` → CEL error).
  - `disallow-capabilities-strict` and `disallow-privilege-escalation`:
    `ReplicationController` covered by legacy autogen but not CEL.
  - `check-ingress-nginx-controller-version-and-annotation-policy`: Pod without
    a `controller` container (legacy non-optional pattern fail vs CEL
    vacuous `all()`).
  - `disallow-latest-tag`: `initContainers` with `:latest` (legacy deny, CEL
    allow).
  - `require-pod-probes`: init/ephemeral containers and Job/CronJob/ReplicaSet
    coverage differences.
  - `require-ro-rootfs`: initContainer missing
    `readOnlyRootFilesystem` (legacy allow, CEL deny).
  - `restrict-seccomp-strict`: no explicit `seccompProfile` (legacy deny, CEL
    default `RuntimeDefault` allow).
  - `validate-probes`: workload with absent probes (legacy treats absent ==
    absent as failing; CEL `has()` checks allow).

Full per-resource results are in [`reports/evaluation.json`](reports/evaluation.json),
pair summary in [`reports/pairs.csv`](reports/pairs.csv), minimized diffs in
[`reports/diffs.json`](reports/diffs.json) /
[`reports/diffs.csv`](reports/diffs.csv), and narrative in
[`reports/findings.md`](reports/findings.md).

## Quick start

Requires Python 3.11+ and [uv](https://docs.astral.sh/uv/) (Linux x86_64 for
the pinned upstream release binaries).

```bash
uv sync --dev
uv run python experiments/setup_clis.py   # downloads pinned Kyverno CLIs into .runtime
uv run pytest                              # offline + live tests
uv run python experiments/check_gate.py    # writes reports/gate.json
```

Regenerate checked-in evidence from the frozen corpus:

```bash
uv run python experiments/run_experiment.py   # ~100s, 8 workers, CPU-only
uv run python experiments/check_gate.py
```

The CLI is installed as `policytwin`:

```bash
uv run policytwin versions
uv run policytwin pairs
uv run policytwin generate gs-restrict-apparmor-profiles --out /tmp/pt-resources
uv run policytwin evaluate kp-disallow-latest-tag
uv run policytwin case d02
uv run policytwin test-case cases/d02-restrict-apparmor-profiles-apparmor-annotation-localhost-foo
uv run policytwin summary
```

## How it works

1. **Pinned corpus** (`policies/corpus.json`): public legacy/CEL validation
   policy pairs extracted from pinned commits; frozen YAML is checked in.
2. **Feature extraction** (`src/policytwin/resources.py`): union of match-block
   workload kinds (including legacy autogen controllers), field paths from
   legacy patterns/foreach/JMESPath conditions and CEL `object.*` expressions,
   and string/boolean/number literals from both forms.
3. **Boundary resource generation**: missing fields, boundary values (including
   wildcard literal expansion such as `localhost/*` → `localhost/foo`),
   init/ephemeral container variants, and workload kinds (Deployment,
   DaemonSet, StatefulSet, ReplicaSet, Job, CronJob, ReplicationController,
   Service, Ingress, etc.).
4. **Offline evaluation** (`src/policytwin/runner.py`): runs pinned
   `kyverno apply --policy-report --output-format json` separately for the
   legacy and CEL form; normalizes results to `allow` / `deny` / `error`.
5. **Minimization** (`src/policytwin/minimize.py`): greedy 1-minimal deletion of
   fields/list items preserving the decision difference, then two fresh runs
   per CLI (2/2).
6. **Export** (`src/policytwin/export.py`): writes
   `cases/<id>/{resource.yaml, legacy/, cel/}` with `kyverno-test.yaml`
   manifests and runs `kyverno test` with the matching pinned CLI.
7. **Gate** (`experiments/check_gate.py`): recomputes every criterion from
   checked-in reports plus live binary/version/hash and `kyverno test` checks.

## API sketch

```python
from policytwin.corpus import iter_pairs
from policytwin.resources import extract_features, generate_resources
from policytwin.runner import evaluate_pair

for pair, legacy, cel in iter_pairs():
    features = extract_features(legacy, cel)
    resources = generate_resources(features)
    ev = evaluate_pair(legacy, cel, [r["doc"] for r in resources])
    print(pair["id"], len(ev["differences"]))
```

## Prior art and honesty notes

- Closest prior art: `kyverno test` (hand-written cases), Kyverno migration
  guide/manual audit advice, Giant Swarm `kyverno-policies` PR #505
  (legacy 37/37 vs CEL 36/37, known AppArmor literal gap), Hexabase post on CEL
  errors + `failurePolicy: Ignore`, Kyverno 1.20 PR #18047 (legacy CLI
  rejection), and a homelab shadow-run PR #269 reportedly finding no
  differences in 36h (its PR pages returned 404 during proposal research).
  `policytwin` automates boundary generation + differential evaluation +
  minimization + `kyverno test` export; it does not replace `kyverno test`.
- Giant Swarm PR #505 was reported as `state: open`, `merged_at: null` by the
  GitHub API on 2026-12-27, while the pinned main snapshot already contains
  `.cel.yaml` templates; we reproduce the PR's documented AppArmor gap
  against that snapshot.
- No GitHub stars/downloads/adoption criteria are part of the gate.

## Limitations

- **CLI vs admission**: offline evaluation has no API server. Policies using
  `resource.Get` / image data / `namespaceObject` can error or behave
  differently from admission. For example `disallow-default-namespace`'s CEL
  form errors on every offline resource (`namespaceObject` absent) and is
  reported but not counted as a policy-logic difference.
- **Snapshot drift**: legacy and CEL policies come from pinned public snapshots
  (same commit for `kyverno/policies`, rendered main for Giant Swarm); some
  differences may be intentional rewrites rather than bugs.
- **Representative minimization**: 14 minimized cases cover 10 distinct pairs;
  raw evaluation found differences in 62 pairs. Minimization is greedy
  1-minimal for the CLI predicate, not a proof of global minimality, and
  minimized YAML may not satisfy full Kubernetes validation (e.g. a shrunk
  `hostPath: {}`).
- **Corpus construction** (`experiments/build_corpus.py`) needs local clones of
  the pinned repos and `helm` for Giant Swarm templates; checked-in frozen
  policies mean evaluation itself needs only the two Kyverno binaries.
- Linux x86_64 binaries are pinned; other architectures need adapting
  `experiments/setup_clis.py`.

## Layout

```
GATE.md                     pre-registered gate copied before building
src/policytwin/             library + CLI
experiments/                setup_clis.py, build_corpus.py, run_experiment.py, check_gate.py
policies/                   frozen public policy pairs + corpus.json + NOTICE.md
cases/                      exported kyverno test-compatible cases
reports/                    checked-in JSON/CSV/Markdown evidence + gate.json
tests/                      offline and live tests (pytest)
docs/methodology.md         detailed method and reproduction notes
```

## License

Apache-2.0. Derived policy YAML retains upstream Apache-2.0 attribution; see
[`policies/NOTICE.md`](policies/NOTICE.md).
