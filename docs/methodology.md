# Methodology

## Scope and pre-registration

`GATE.md` was written before implementation with the parent-provided criteria
copied verbatim. No criterion depends on external adoption, maintainers,
upstream filings, stars, or downloads. The gate is checked locally from
checked-in artifacts plus live pinned-CLI verification.

Scope is **validation rules only**: legacy `kyverno.io/v1` or `v2beta1
ClusterPolicy` rules with `validate` (no CEL expressions in legacy rules) and
CEL `policies.kyverno.io/* ValidatingPolicy`. Mutation, generation, image
verification, cleanup, and PolicyException semantics are out of scope.

## Pinned tools and corpus

- **Legacy CLI**: Kyverno CLI v1.19.2 (`kyverno-cli_v1.19.2_linux_x86_64.tar.gz`,
  archive sha256 `357eaf1d…bf4a`, binary sha256 `dd492a23…eea8`), the last
  CLI line that evaluates legacy `ClusterPolicy`.
- **CEL CLI**: Kyverno CLI v1.20.0 (`kyverno-cli_v1.20.0_linux_x86_64.tar.gz`,
  archive sha256 `06b8f3ca…942e2`, binary sha256 `26054ccd…f488`), which
  evaluates `ValidatingPolicy` and rejects legacy policies.
- Binaries are downloaded by `experiments/setup_clis.py` into ignored
  `.runtime/bin/k119/kyverno` and `.runtime/bin/k120/kyverno`; archive and
  binary hashes plus `kyverno version` output are recorded in
  `reports/tool_versions.json`.
- `experiments/build_corpus.py` extracted pairs from local pinned clones:
  - `kyverno/policies` branch `release-1.19`, commit
    `693ea0215f96347dbd71203e6d1a824efd12f7c8`: legacy validation
    `ClusterPolicy` paired by `metadata.name` with `ValidatingPolicy` in the
    same commit (117 pairs).
  - `giantswarm/kyverno-policies` branch `main`, commit
    `36e048aac35e1d6a445c43b6952125f486a2c4d8`: chart rendered with Helm
    3.22.2 using `--set policyType=ClusterPolicy` and
    `--set policyType=ValidatingPolicy` plus `podSecurityStandard=restricted`;
    documents paired by `metadata.name` (17 pairs).
  - Frozen YAML and provenance are checked in under `policies/` so evaluation
    needs no network and no source clones.

## Feature extraction and boundary generation

`src/policytwin/resources.py` is policy-name agnostic:

1. **Match kinds**: union of legacy `rules[].match.(any|all)[].resources.kinds`
   (including legacy default/annotated `autogen-controllers` controllers) and
   VPol `matchConstraints.resourceRules[].resources` mapped to Kubernetes
   kinds (`pods`→`Pod`, `cronjobs`→`CronJob`, subresources like
   `pods/ephemeralcontainers`→`Pod`, …).
2. **Field paths**:
   - legacy `pattern`/`anyPattern` maps and `foreach[].pattern` trees,
     stripping Kyverno anchors (`=`, `(`);
   - legacy `foreach[].list`, preconditions and deny conditions containing
     `request.object.*` and `request.object.spec.[a, b][]` JMESPath, expanded
     into concrete paths (including filter field names such as `hostPath`);
   - CEL `variables[].expression`, `validations[].expression` and
     `matchConditions[].expression`: `object.*` paths (handling optional `.?`)
     and loop-variable tails such as `container.volumeMounts`,
     `container.securityContext.readOnlyRootFilesystem`,
     `c.securityContext.appArmorProfile.type`.
3. **Literals**: pattern leaves, JMESPath condition values and quoted strings
   in CEL expressions. Wildcard literals such as `localhost/*`,
   `runtime/default | localhost/*`, `!*:latest`, `!default` are expanded into
   concrete boundary candidates (`localhost/foo`, `nginx:latest`, `default`).
4. **Resource generation**: for matched workload kinds, generate a good
   baseline plus:
   - **missing fields**: minimal Pod/workload, no probes/resources/metadata/
     securityContext, hostPath volume with unmounted container;
   - **boundary values**: privileged, allowPrivilegeEscalation, root UID,
     RWO rootfs false, added capabilities, procMount, latest/no-tag/untrusted
     images, host namespaces/ports, sysctls, seccomp/appArmor profiles,
     AppArmor annotations (from wildcard literals), priority class, namespace,
     labels/annotations, Service/Ingress variants;
   - **init/ephemeral containers**: privileged/latest/missing-securityContext
     initContainers and ephemeralContainers;
   - **workload kinds**: Deployment, DaemonSet, StatefulSet, ReplicaSet, Job,
     CronJob, ReplicationController skeletons (plus Application/AppProject
     when matched).
   Duplicate documents are merged, recording categories and trigger paths.
   `reports/coverage.json` records extracted paths, categories, resources and
   evaluation status per pair.

## Evaluation and normalization

`src/policytwin/runner.py` writes one policy and all generated resources for a
pair to a temp directory, then invokes each CLI separately:

```
kyverno apply policy.yaml --resource resources/ --policy-report --output-format json --continue-on-error
```

Warnings (the 1.19 legacy deprecation warning is printed to stdout) precede
the JSON line; the last JSON object with `results` is parsed. Per resource:

- any `error` result → **error**;
- else any `fail`/`warn` → **deny**;
- else (`pass`/`skip`/no result) → **allow**.

A batch with no JSON is valid "no matches" only when the CLI made no error;
otherwise it is recorded as a failed batch (`ok: false`). One pair
(`kp-check-hpa-exists`) crashes the 1.19 CLI and is excluded from valid-pair
counts; 133/134 pairs evaluate with both forms.

## Difference selection, minimization, and repetitions

All pairs with differences are recorded in `reports/evaluation.json` and
`reports/pairs.csv`. For minimization, `experiments/run_experiment.py`
selects:

1. all observed differences for the cited Giant Swarm AppArmor pair
   (`gs-restrict-apparmor-profiles`) and for the missing-field pair
   (`kp-ensure-readonly-hostpath`);
2. one ReplicationController autogen difference (a documented PR #505 gap);
3. best-scored differences from distinct remaining pairs, preferring
   `allow↔deny`, then `allow↔error`, then `deny↔error`, with bonuses for
   init-container/workload-kind resources and non-ReplicationController cases,
   up to 14 cases.

`src/policytwin/minimize.py` greedily deletes dict keys and list items (in
shallow-first order) whenever both pinned CLIs still disagree, protecting
resource identity (`apiVersion`, `kind`, `metadata.name`) and container
`name`/`image`, and rejecting structurally invalid candidates. The result is
1-minimal for the single-deletion predicate. Each minimized resource is then
evaluated in two fresh runs per CLI (2/2) and must produce consistent,
different, non-`tool_error` decisions.

## Export and gate

`src/policytwin/export.py` writes for each case:

```
cases/<id>/resource.yaml
cases/<id>/legacy/policy.yaml + kyverno-test.yaml
cases/<id>/cel/policy.yaml    + kyverno-test.yaml
```

Test manifests use `apiVersion: cli.kyverno.io/v1alpha1`, expected results from
the observed raw rule results (or `pass` for no-match), and relative paths
(`../resource.yaml`). Each case is immediately verified with `kyverno test`
using 1.19.2 for legacy and 1.20.0 for CEL.

`experiments/check_gate.py` recomputes every success/kill criterion from
checked-in reports and live checks: binaries exist, `kyverno version` and
binary sha256 match `reports/tool_versions.json`, all exported cases pass live
`kyverno test` with the matching pinned CLI, required reports exist, CLI
`--help` works, and >=15 tests exist. It writes `reports/gate.json` and exits
non-zero if `gate_passed` is false.

## Cited finding interpretation

- The proposal's cited AppArmor gap is documented in Giant Swarm PR #505's PR
  body: the CEL policy checks `object.metadata.annotations[k] in ['',
  'runtime/default', 'localhost/*']`, comparing `localhost/*` literally, while
  the legacy pattern `"runtime/default | localhost/*"` is a wildcard. The probe
  annotation `localhost/foo` reproduces this exactly (legacy allow, CEL deny).
  Two additional AppArmor differences appear: legacy rejects an empty
  annotation value while CEL allows `''`, and legacy does not inspect the newer
  `spec/container.securityContext.appArmorProfile` fields that CEL checks.
- The proposal mentions "a missing-field error" without naming a policy. We
  reproduce a concrete one: `ensure-readonly-hostpath` CEL uses
  `container.volumeMounts.orValue([])` without optional access, so a Pod with a
  hostPath volume whose container omits `volumeMounts` yields
  `error: no such key: volumeMounts` while legacy passes (legacy JMESPath
  count is 0/0). We also record a separate offline-CLI `namespaceObject` error
  (`disallow-default-namespace`) explicitly as a CLI-vs-admission environment
  difference, not policy logic.

## Bounded prior-art check

We inspected the Kyverno 1.19.2/1.20.0 CLI command surface (`version`, `apply`,
`test` help and behavior), the `kyverno/policies` repository layout (legacy,
`-cel`, `-vpol` policy dirs plus `.kyverno-test` and chainsaw tests), and the
proposal's cited sources. No bundled Kyverno tool generates boundary resources
and differentially compares legacy vs CEL policies; `kyverno test` runs
hand-written expectations and is used here as the export format, not replaced.
