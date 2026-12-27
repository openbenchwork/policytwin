# Third-party policy snapshots

`policies/` contains frozen copies of validation policies used as the public
corpus. All upstream repositories are licensed under Apache-2.0:

- **kyverno/policies** (`https://github.com/kyverno/policies`), branch
  `release-1.19`, commit `693ea0215f96347dbd71203e6d1a824efd12f7c8`.
  Legacy `ClusterPolicy` (`kyverno.io/v1`) and `ValidatingPolicy`
  (`policies.kyverno.io/*`) validation documents paired by `metadata.name`.
  Source paths are recorded per pair in `policies/corpus.json`.
- **giantswarm/kyverno-policies**
  (`https://github.com/giantswarm/kyverno-policies`), branch `main`, commit
  `36e048aac35e1d6a445c43b6952125f486a2c4d8`. Policies rendered from
  `helm/kyverno-policies/charts/kyverno-policies` with Helm 3.22.2 using
  `policyType=ClusterPolicy` and `policyType=ValidatingPolicy`
  (`podSecurityStandard=restricted`), paired by `metadata.name`. Known gap
  context: PR #505 (`https://github.com/giantswarm/kyverno-policies/pull/505`).

`policies/corpus.json` records the exact source path/commit for every pair.
Upstream copyright and license terms remain with their authors. The rest of
this repository is Apache-2.0 (see top-level `LICENSE`).
