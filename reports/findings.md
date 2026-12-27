# policytwin findings

Generated deterministically by `experiments/run_experiment.py`.

## Pinned tools and corpus

- Legacy CLI: Kyverno `1.19.2` (.runtime/bin/k119/kyverno, sha256 `dd492a230e3f7c68…`)
- CEL CLI: Kyverno `1.20.0` (.runtime/bin/k120/kyverno, sha256 `26054ccd42f4f1ed…`)
- Policy pairs: 134 (kyverno/policies release-1.19 legacy+VPol pairs and Giant Swarm kyverno-policies rendered legacy+VPol pairs).
- Pairs with both forms evaluated offline: 133/134.
- Generated resources: 4254 across 133 pairs; category pair counts: baseline=120, boundary_values=112, container_variants=99, init_containers=99, missing_fields=133, workload_kinds=92.

## Raw differential evaluation

- Pairs with at least one decision difference: 62 / 133 evaluated pairs.
- Differing resource observations: 385 (legacy vs CEL outcomes: allow->deny=19, allow->error=99, deny->allow=128, deny->error=50, error->allow=75, error->deny=14).
- Offline CLI caveats: context-dependent policies that call `resource.Get` or use image data produce CEL errors unrelated to policy logic; `namespaceObject` is absent in offline CLI runs (`disallow-default-namespace` errors on every resource). Those observations are reported but not used to claim policy-logic differences.

## Cited findings

### AppArmor difference: reproduced

- Pair: `gs-restrict-apparmor-profiles` (giantswarm-kyverno-policies)
- Observed: `legacy=allow cel=deny cel_statuses=['fail']` (2/2 runs per CLI consistent: True)
- CEL message: `AppArmor profiles must be restricted. The fields metadata.annotations['container.apparmor.security.beta.kubernetes.io/*'], spec.securityContext.appArmorProfile.type, spec.containers[*].securityContext.appArmorProfile.typ`
- Note: Giant Swarm kyverno-policies PR #505 known gap: CEL compares 'localhost/*' literally.

### Missing-field error: reproduced

- Pair: `kp-ensure-readonly-hostpath` (kyverno-policies)
- Observed: `legacy=allow cel=error cel_statuses=['error']` (2/2 runs per CLI consistent: True)
- CEL message: `error: no such key: volumeMounts`
- Note: CEL validation reads container.volumeMounts without optional access; legacy passes.

## Minimized decision differences

Each row was shrunk with a greedy 1-minimal deleter and re-evaluated twice per pinned CLI (2/2 consistent). Exported `kyverno test` cases live under `cases/<id>/` and are verified with the matching pinned CLI.

| id | pair | legacy | CEL | repeats | kyverno test (legacy/CEL) |
|---|---|---|---|---|---|
| `d01-restrict-apparmor-profiles-apparmor-annotation-empty` | `restrict-apparmor-profiles` | deny | allow | 2/2 (consistent) | pass/pass |
| `d02-restrict-apparmor-profiles-apparmor-annotation-localhost-foo` | `restrict-apparmor-profiles` | allow | deny | 2/2 (consistent) | pass/pass |
| `d03-restrict-apparmor-profiles-apparmor-profile-container-unconfined` | `restrict-apparmor-profiles` | allow | deny | 2/2 (consistent) | pass/pass |
| `d04-restrict-apparmor-profiles-apparmor-profile-pod-unconfined` | `restrict-apparmor-profiles` | allow | deny | 2/2 (consistent) | pass/pass |
| `d05-ensure-readonly-hostpath-hostpath-docker-sock` | `ensure-readonly-hostpath` | allow | error | 2/2 (consistent) | pass/pass |
| `d06-ensure-readonly-hostpath-hostpath-volume-unmounted` | `ensure-readonly-hostpath` | allow | error | 2/2 (consistent) | pass/pass |
| `d07-disallow-capabilities-strict-workload-replicationcontroller-miss` | `disallow-capabilities-strict` | deny | allow | 2/2 (consistent) | pass/pass |
| `d08-check-ingress-nginx-controller-version-and-annotation-policy-ini` | `check-ingress-nginx-controller-version-and-annotation-policy` | deny | allow | 2/2 (consistent) | pass/pass |
| `d09-disallow-latest-tag-init-latest` | `disallow-latest-tag` | deny | allow | 2/2 (consistent) | pass/pass |
| `d10-require-pod-probes-init-privileged` | `require-pod-probes` | allow | deny | 2/2 (consistent) | pass/pass |
| `d11-require-ro-rootfs-init-privileged` | `require-ro-rootfs` | allow | deny | 2/2 (consistent) | pass/pass |
| `d12-restrict-seccomp-strict-init-privileged` | `restrict-seccomp-strict` | deny | allow | 2/2 (consistent) | pass/pass |
| `d13-validate-probes-workload-statefulset-privileged-latest` | `validate-probes` | deny | allow | 2/2 (consistent) | pass/pass |
| `d14-disallow-privilege-escalation-workload-replicationcontroller-pri` | `disallow-privilege-escalation` | deny | allow | 2/2 (consistent) | pass/pass |

### `d01-restrict-apparmor-profiles-apparmor-annotation-empty` — `restrict-apparmor-profiles`

- Source: giantswarm-kyverno-policies / policy pair `gs-restrict-apparmor-profiles`
- Original generated resource: `apparmor-annotation-empty`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: CEL allows the empty string in its allowed annotation values ['', 'runtime/default', 'localhost/*']; legacy pattern 'runtime/default | localhost/*' rejects an empty annotation value.
- Minimal YAML: `cases/d01-restrict-apparmor-profiles-apparmor-annotation-empty/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-annotation-empty
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: ''
spec:
  containers:
  - name: app
    image: nginx:1.25
```

### `d02-restrict-apparmor-profiles-apparmor-annotation-localhost-foo` — `restrict-apparmor-profiles`

- Source: giantswarm-kyverno-policies / policy pair `gs-restrict-apparmor-profiles`
- Original generated resource: `apparmor-annotation-localhost-foo`
- Decisions: legacy `allow`, CEL `deny`
- Root cause: CEL compares annotation values against the literal 'localhost/*' (and checks spec/container appArmorProfile fields) while the legacy pattern treats 'localhost/*' as a prefix wildcard and only inspects metadata annotations.
- Minimal YAML: `cases/d02-restrict-apparmor-profiles-apparmor-annotation-localhost-foo/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-annotation-localhost-foo
  annotations:
    container.apparmor.security.beta.kubernetes.io/app: localhost/foo
spec:
  containers:
  - name: app
    image: nginx:1.25
```

### `d03-restrict-apparmor-profiles-apparmor-profile-container-unconfined` — `restrict-apparmor-profiles`

- Source: giantswarm-kyverno-policies / policy pair `gs-restrict-apparmor-profiles`
- Original generated resource: `apparmor-profile-container-unconfined`
- Decisions: legacy `allow`, CEL `deny`
- Root cause: Legacy pattern only inspects metadata annotations; CEL additionally validates spec/container securityContext.appArmorProfile.type against RuntimeDefault/Localhost.
- Minimal YAML: `cases/d03-restrict-apparmor-profiles-apparmor-profile-container-unconfined/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-profile-container-unconfined
spec:
  containers:
  - name: app
    image: nginx:1.25
    securityContext:
      appArmorProfile:
        type: Unconfined
```

### `d04-restrict-apparmor-profiles-apparmor-profile-pod-unconfined` — `restrict-apparmor-profiles`

- Source: giantswarm-kyverno-policies / policy pair `gs-restrict-apparmor-profiles`
- Original generated resource: `apparmor-profile-pod-unconfined`
- Decisions: legacy `allow`, CEL `deny`
- Root cause: Legacy pattern only inspects metadata annotations; CEL additionally validates spec/container securityContext.appArmorProfile.type against RuntimeDefault/Localhost.
- Minimal YAML: `cases/d04-restrict-apparmor-profiles-apparmor-profile-pod-unconfined/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: apparmor-profile-pod-unconfined
spec:
  containers:
  - name: app
    image: nginx:1.25
  securityContext:
    appArmorProfile:
      type: Unconfined
```

### `d05-ensure-readonly-hostpath-hostpath-docker-sock` — `ensure-readonly-hostpath`

- Source: kyverno-policies / policy pair `kp-ensure-readonly-hostpath`
- Original generated resource: `hostpath-docker-sock`
- Decisions: legacy `allow`, CEL `error`
- Root cause: CEL calls container.volumeMounts.orValue([]) without optional access; a container that omits volumeMounts raises 'no such key: volumeMounts'. Legacy JMESPath counts zero mounts and passes the precondition/check.
- Minimal YAML: `cases/d05-ensure-readonly-hostpath-hostpath-docker-sock/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hostpath-docker-sock
spec:
  containers:
  - name: app
    image: nginx:1.25
  volumes:
  - name: docker
    hostPath: {}
```

### `d06-ensure-readonly-hostpath-hostpath-volume-unmounted` — `ensure-readonly-hostpath`

- Source: kyverno-policies / policy pair `kp-ensure-readonly-hostpath`
- Original generated resource: `hostpath-volume-unmounted`
- Decisions: legacy `allow`, CEL `error`
- Root cause: CEL calls container.volumeMounts.orValue([]) without optional access; a container that omits volumeMounts raises 'no such key: volumeMounts'. Legacy JMESPath counts zero mounts and passes the precondition/check.
- Minimal YAML: `cases/d06-ensure-readonly-hostpath-hostpath-volume-unmounted/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: hostpath-volume-unmounted
spec:
  containers:
  - name: app
    image: nginx:1.25
  volumes:
  - name: hostpath
    hostPath: {}
```

### `d07-disallow-capabilities-strict-workload-replicationcontroller-miss` — `disallow-capabilities-strict`

- Source: giantswarm-kyverno-policies / policy pair `gs-disallow-capabilities-strict`
- Original generated resource: `workload-replicationcontroller-missing-probes`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: Legacy Kyverno autogen covers ReplicationController while the CEL ValidatingPolicy autogen/matchConstraints for this pair do not, so legacy denies and CEL allows ReplicationController resources.
- Minimal YAML: `cases/d07-disallow-capabilities-strict-workload-replicationcontroller-miss/resource.yaml`
```yaml
apiVersion: v1
kind: ReplicationController
metadata:
  name: workload-replicationcontroller-missing-probes
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx:1.25
```

### `d08-check-ingress-nginx-controller-version-and-annotation-policy-ini` — `check-ingress-nginx-controller-version-and-annotation-policy`

- Source: kyverno-policies / policy pair `kp-check-ingress-nginx-controller-version-and-annotation-policy`
- Original generated resource: `init-privileged`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: Legacy pattern list entry for a container named controller is not optional, so Pods without a controller container fail; CEL all() over matching controller containers is vacuously true.
- Minimal YAML: `cases/d08-check-ingress-nginx-controller-version-and-annotation-policy-ini/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: init-privileged
spec:
  containers:
  - name: app
    image: nginx:1.25
```

### `d09-disallow-latest-tag-init-latest` — `disallow-latest-tag`

- Source: kyverno-policies / policy pair `kp-disallow-latest-tag`
- Original generated resource: `init-latest`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: Legacy foreach walks containers, initContainers and ephemeralContainers; CEL validations only inspect object.spec.containers, so mutable tags in init/ephemeral containers pass.
- Minimal YAML: `cases/d09-disallow-latest-tag-init-latest/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: init-latest
spec:
  containers:
  - name: app
    image: nginx:1.25
  initContainers:
  - name: init
    image: busybox:latest
```

### `d10-require-pod-probes-init-privileged` — `require-pod-probes`

- Source: kyverno-policies / policy pair `kp-require-pod-probes`
- Original generated resource: `init-privileged`
- Decisions: legacy `allow`, CEL `deny`
- Root cause: CEL allContainers includes init/ephemeral containers and its matchConstraints cover Job/CronJob/ReplicaSet; legacy foreach only walks spec.containers and its autogen list omits those controllers.
- Minimal YAML: `cases/d10-require-pod-probes-init-privileged/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: init-privileged
spec:
  containers:
  - name: app
    image: nginx:1.25
    readinessProbe: {}
  initContainers:
  - name: init
    image: busybox:1.36
```

### `d11-require-ro-rootfs-init-privileged` — `require-ro-rootfs`

- Source: kyverno-policies / policy pair `kp-require-ro-rootfs`
- Original generated resource: `init-privileged`
- Decisions: legacy `allow`, CEL `deny`
- Root cause: Legacy pattern inspects spec.containers only; CEL allContainers includes initContainers and ephemeralContainers.
- Minimal YAML: `cases/d11-require-ro-rootfs-init-privileged/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: init-privileged
spec:
  containers:
  - name: app
    image: nginx:1.25
    securityContext:
      readOnlyRootFilesystem: true
  initContainers:
  - name: init
    image: busybox:1.36
```

### `d12-restrict-seccomp-strict-init-privileged` — `restrict-seccomp-strict`

- Source: kyverno-policies / policy pair `kp-restrict-seccomp-strict`
- Original generated resource: `init-privileged`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: CEL uses optional field defaults to RuntimeDefault when seccompProfile is absent; legacy anyPattern requires an explicit seccompProfile.type on Pod/containers.
- Minimal YAML: `cases/d12-restrict-seccomp-strict-init-privileged/resource.yaml`
```yaml
apiVersion: v1
kind: Pod
metadata:
  name: init-privileged
spec:
  containers:
  - name: app
    image: nginx:1.25
```

### `d13-validate-probes-workload-statefulset-privileged-latest` — `validate-probes`

- Source: kyverno-policies / policy pair `kp-validate-probes`
- Original generated resource: `workload-statefulset-privileged-latest`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: Legacy JMESPath treats two absent probes as equal (readinessProbe == livenessProbe) and denies; CEL uses has() checks so absent probes do not satisfy exists() and the negated validation allows.
- Minimal YAML: `cases/d13-validate-probes-workload-statefulset-privileged-latest/resource.yaml`
```yaml
apiVersion: apps/v1
kind: StatefulSet
metadata:
  name: workload-statefulset-privileged-latest
spec:
  template:
    spec:
      containers:
      - name: app
        image: nginx:latest
```

### `d14-disallow-privilege-escalation-workload-replicationcontroller-pri` — `disallow-privilege-escalation`

- Source: giantswarm-kyverno-policies / policy pair `gs-disallow-privilege-escalation`
- Original generated resource: `workload-replicationcontroller-privileged-latest`
- Decisions: legacy `deny`, CEL `allow`
- Root cause: Legacy Kyverno autogen covers ReplicationController while the CEL ValidatingPolicy autogen/matchConstraints for this pair do not, so legacy denies and CEL allows ReplicationController resources.
- Minimal YAML: `cases/d14-disallow-privilege-escalation-workload-replicationcontroller-pri/resource.yaml`
```yaml
apiVersion: v1
kind: ReplicationController
metadata:
  name: workload-replicationcontroller-privileged-latest
```

## Prior-art / equivalent-tool check

Within this bounded search no Kyverno-shipped equivalent differential tool was found; kyverno test is complementary (it runs cases, policytwin generates them).
- Kyverno CLI 1.19.2/1.20.0 commands (version, apply, test): kyverno test evaluates hand-written expectations; kyverno apply evaluates one policy file against resources. Neither generates boundary resources nor diffs legacy vs CEL forms, and 1.20 rejects legacy ClusterPolicy.
- kyverno/policies release-1.19 and main repositories: Policies include .kyverno-test cases and chainsaw tests, but no equivalent differential generator comparing legacy and ValidatingPolicy decisions.
- Proposal prior art: Giant Swarm PR #505, Hexabase CEL failurePolicy Ignore post, Kyverno #18047, homelab shadow run PR #269: Prior art is manual migration/audit or hand-written tests; PR #269 was reported as no real differences in 36h but was unreachable (404) during proposal research. No bundled equivalence tool identified.

## Limitations

- Evaluation is CLI/offline only (no Kubernetes API server or admission webhook); CLI-vs-admission differences are documented above.
- The corpus is a pinned snapshot (kyverno/policies release-1.19 and Giant Swarm main 2026-12-27); policies that changed between legacy and CEL snapshots may include intentional rewrites as well as migration bugs.
- Minimized repros are minimal for the pinned CLI evaluators, not necessarily valid full Kubernetes objects (e.g. a hostPath volume may be shrunk to `{}`).
- The minimized set is a representative subset of all raw differing pairs; raw counts include policies whose CEL expression requires cluster context.
- Giant Swarm PR #505 was reported by the GitHub API as `open` with `merged_at: null` on 2026-12-27, while the pinned main snapshot already contains `.cel.yaml` templates; we cite the PR body's documented AppArmor gap and reproduce it against main.

