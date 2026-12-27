#!/usr/bin/env python3
"""Run the policytwin differential experiment and write checked-in evidence.

Steps:
  1. verify pinned Kyverno CLIs and record versions/hashes;
  2. extract match kinds/field paths and generate boundary resources for every
     public policy pair in policies/corpus.json;
  3. evaluate legacy (1.19.2) and CEL (1.20.0) forms offline for every pair;
  4. select representative raw differences, minimize each resource with a
     greedy 1-minimal shrinker, repeat 2/2 per pinned CLI and export
     kyverno test-compatible cases;
  5. run the cited AppArmor and missing-field probes;
  6. write JSON/CSV/Markdown reports and prior-art notes.
"""

from __future__ import annotations

import argparse
import concurrent.futures
import csv
import hashlib
import json
import shutil
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from policytwin.corpus import iter_pairs  # noqa: E402
from policytwin.export import write_kyverno_test_case  # noqa: E402
from policytwin.minimize import minimize, repeat_outcomes  # noqa: E402
from policytwin.resources import (  # noqa: E402
    extract_features,
    generate_resources,
    generation_report,
    resource_to_yaml,
)
from policytwin.runner import (  # noqa: E402
    CEL_CLI,
    CEL_VERSION,
    LEGACY_CLI,
    LEGACY_VERSION,
    OutcomeCache,
    evaluate_pair,
    tool_version,
)

ARCHIVE_SHA = {
    "legacy": "357eaf1df8bc24ddd5a73979fadeaae6a032e8710f11af264229756e4956bf4a",
    "cel": "06b8f3ca7b5626473be8fb4d343ad54ab84e317142766f72420e7d44b80942e2",
}
ARCHIVE_URL = {
    "legacy": (
        "https://github.com/kyverno/kyverno/releases/download/v1.19.2/"
        "kyverno-cli_v1.19.2_linux_x86_64.tar.gz"
    ),
    "cel": (
        "https://github.com/kyverno/kyverno/releases/download/v1.20.0/"
        "kyverno-cli_v1.20.0_linux_x86_64.tar.gz"
    ),
}

ROOT_CAUSES = {
    "restrict-apparmor-profiles": (
        "CEL compares annotation values against the literal 'localhost/*' (and checks "
        "spec/container appArmorProfile fields) while the legacy pattern treats "
        "'localhost/*' as a prefix wildcard and only inspects metadata annotations."
    ),
    "ensure-readonly-hostpath": (
        "CEL calls container.volumeMounts.orValue([]) without optional access; a container "
        "that omits volumeMounts raises 'no such key: volumeMounts'. Legacy JMESPath counts "
        "zero mounts and passes the precondition/check."
    ),
    "disallow-latest-tag": (
        "Legacy foreach walks containers, initContainers and ephemeralContainers; CEL "
        "validations only inspect object.spec.containers, so mutable tags in init/ephemeral "
        "containers pass."
    ),
    "require-ro-rootfs": (
        "Legacy pattern inspects spec.containers only; CEL allContainers includes "
        "initContainers and ephemeralContainers."
    ),
    "restrict-seccomp-strict": (
        "CEL uses optional field defaults to RuntimeDefault when seccompProfile is absent; "
        "legacy anyPattern requires an explicit seccompProfile.type on Pod/containers."
    ),
    "require-pod-probes": (
        "CEL allContainers includes init/ephemeral containers and its matchConstraints cover "
        "Job/CronJob/ReplicaSet; legacy foreach only walks spec.containers and its autogen "
        "list omits those controllers."
    ),
    "validate-probes": (
        "Legacy JMESPath treats two absent probes as equal (readinessProbe == livenessProbe) "
        "and denies; CEL uses has() checks so absent probes do not satisfy exists() and the "
        "negated validation allows."
    ),
    "check-ingress-nginx-controller-version-and-annotation-policy": (
        "Legacy pattern list entry for a container named controller is not optional, so Pods "
        "without a controller container fail; CEL all() over matching controller containers "
        "is vacuously true."
    ),
}


def _file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def build_tool_versions() -> dict:
    record = {"schema": 1, "mode": "local-offline", "tools": {}}
    for role, cli, expected, archive in (
        ("legacy", LEGACY_CLI, LEGACY_VERSION, ROOT / ".runtime/bin/k119.tgz"),
        ("cel", CEL_CLI, CEL_VERSION, ROOT / ".runtime/bin/k120.tgz"),
    ):
        info = tool_version(cli)
        if not info["exists"]:
            raise SystemExit(f"missing pinned CLI for {role}: {cli}")
        if (info["version"] or "").lstrip("v") != expected:
            raise SystemExit(f"{role} version mismatch: {info['version']} != {expected}")
        record["tools"][role] = {
            "name": "kyverno-cli",
            "role": role,
            "version": (info["version"] or "").lstrip("v"),
            "binary": str(cli.relative_to(ROOT)),
            "binary_sha256": _file_sha256(cli),
            "download_url": ARCHIVE_URL[role],
            "archive_sha256": ARCHIVE_SHA[role],
            "archive_sha256_verified": archive.exists()
            and _file_sha256(archive) == ARCHIVE_SHA[role],
            "version_output": info["output"],
        }
    return record


def _class_score(left: str, right: str) -> int:
    s = {left, right}
    if s == {"allow", "deny"}:
        return 100
    if s == {"allow", "error"}:
        return 80
    if s == {"deny", "error"}:
        return 60
    return 0


def _candidate_score(diff: dict, meta: dict) -> int:
    score = _class_score(diff["legacy_decision"], diff["cel_decision"])
    cats = meta.get("categories", [])
    if "init_containers" in cats:
        score += 15
    if "workload_kinds" in cats:
        score += 10
    if "replicationcontroller" not in diff["resource"]:
        score += 10
    return score


def process_pair(item: tuple) -> dict:
    pair, legacy_doc, cel_doc = item
    features = extract_features(legacy_doc, cel_doc)
    resources = generate_resources(features)
    docs = [r["doc"] for r in resources]
    ev = evaluate_pair(legacy_doc, cel_doc, docs)
    rep = generation_report(features, resources)
    meta_by_name = {r["name"]: r for r in resources}
    diffs = []
    for d in ev["differences"]:
        if "tool_error" in (d["legacy_decision"], d["cel_decision"]):
            continue
        meta = meta_by_name.get(d["resource"], {})
        diffs.append(
            {
                **d,
                "categories": meta.get("categories", []),
                "trigger_paths": meta.get("trigger_paths", []),
            }
        )
    return {
        "pair": pair,
        "legacy_doc": legacy_doc,
        "cel_doc": cel_doc,
        "features": features,
        "resources": resources,
        "generation": rep,
        "eval": ev,
        "differences": diffs,
    }


def select_differences(results: list[dict], max_diffs: int) -> list[dict]:
    """Pick the cited pairs plus top-scored differences from distinct pairs."""
    by_id = {r["pair"]["id"]: r for r in results}
    selected: list[dict] = []
    used_pairs: set[str] = set()

    def add_candidate(res: dict, diff: dict, cited: str = "") -> None:
        selected.append(
            {
                "pair": res["pair"],
                "legacy_doc": res["legacy_doc"],
                "cel_doc": res["cel_doc"],
                "diff": diff,
                "resource_meta": next(r for r in res["resources"] if r["name"] == diff["resource"]),
                "cited": cited,
            }
        )

    # 1. Cited AppArmor pair from Giant Swarm PR #505 (all observed diffs).
    for pid, tag in (
        ("gs-restrict-apparmor-profiles", "apparmor"),
        ("kp-ensure-readonly-hostpath", "missing_field"),
    ):
        res = by_id.get(pid)
        if not res or not res["differences"]:
            continue
        used_pairs.add(pid)
        for diff in sorted(res["differences"], key=lambda d: d["resource"]):
            add_candidate(res, diff, tag)

    if len(selected) >= max_diffs:
        return selected[:max_diffs]

    # 2. One representative ReplicationController autogen difference.
    rc_choices = []
    for res in results:
        if res["pair"]["id"] in used_pairs:
            continue
        scored = []
        for diff in res["differences"]:
            meta = next(r for r in res["resources"] if r["name"] == diff["resource"])
            if "replicationcontroller" in diff["resource"]:
                scored.append((_candidate_score(diff, meta), diff, meta))
        if scored:
            scored.sort(key=lambda x: (-x[0], x[1]["resource"]))
            rc_choices.append((scored[0][0], res["pair"]["id"], res, scored[0][1], scored[0][2]))
    if rc_choices:
        rc_choices.sort(key=lambda x: (-x[0], x[1]))
        _, pid, res, diff, meta = rc_choices[0]
        used_pairs.add(pid)
        add_candidate(res, diff, "autogen_replicationcontroller")

    if len(selected) >= max_diffs:
        return selected[:max_diffs]

    # 3. Best candidate per remaining pair, ranked by decision class/categories.
    ranked = []
    for res in results:
        if res["pair"]["id"] in used_pairs or not res["differences"]:
            continue
        best = None
        for diff in res["differences"]:
            meta = next(r for r in res["resources"] if r["name"] == diff["resource"])
            sc = _candidate_score(diff, meta)
            item = (sc, diff["resource"], diff, meta)
            if best is None or (item[0], item[1]) > (best[0], best[1]):
                best = item
        if best and best[0] >= 80:
            ranked.append((-best[0], res["pair"]["id"], best[2], res, best[3]))
    ranked.sort(key=lambda x: (x[0], x[1]))
    for _, pid, diff, res, _meta in ranked:
        if len(selected) >= max_diffs:
            break
        if pid in used_pairs:
            continue
        used_pairs.add(pid)
        add_candidate(res, diff, "")

    return selected[:max_diffs]


def _slugify(text: str) -> str:
    out = []
    for ch in text.lower():
        if ch.isalnum():
            out.append(ch)
        elif out and out[-1] != "-":
            out.append("-")
    return "".join(out).strip("-")


def minimize_selected(candidate: dict) -> dict:
    legacy_doc = candidate["legacy_doc"]
    cel_doc = candidate["cel_doc"]
    original_resource = candidate["resource_meta"]["doc"]
    cache = OutcomeCache(legacy_doc, cel_doc)
    res = minimize(cache, original_resource)
    minimized = res["minimized"]
    repetitions = repeat_outcomes(minimized, legacy_doc, cel_doc, repeats=2)
    return {
        "candidate": candidate,
        "minimize": res,
        "repetitions": repetitions,
    }


def root_cause_for(pair: dict, diff: dict, minimized: dict | None = None) -> str:
    minimized = minimized or {}
    serialized = f"{diff.get('resource', '')} {minimized.get('kind', '')}"
    if "replicationcontroller" in serialized.lower():
        return (
            "Legacy Kyverno autogen covers ReplicationController while the CEL "
            "ValidatingPolicy autogen/matchConstraints for this pair do not, so legacy "
            "denies and CEL allows ReplicationController resources."
        )
    name = pair["policy_name"]
    if name == "restrict-apparmor-profiles" and minimized:
        ann = (minimized.get("metadata") or {}).get("annotations") or {}
        if "appArmorProfile" in str(minimized):
            return (
                "Legacy pattern only inspects metadata annotations; CEL additionally "
                "validates spec/container securityContext.appArmorProfile.type against "
                "RuntimeDefault/Localhost."
            )
        if ann and any(v == "" for v in ann.values()):
            return (
                "CEL allows the empty string in its allowed annotation values "
                "['', 'runtime/default', 'localhost/*']; legacy pattern 'runtime/default | "
                "localhost/*' rejects an empty annotation value."
            )
    return ROOT_CAUSES.get(name, "Observed decision difference; see messages and case resource.")


def write_cited_findings(by_id: dict) -> dict:
    apparmor_res = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "apparmor-localhost-probe",
            "annotations": {"container.apparmor.security.beta.kubernetes.io/app": "localhost/foo"},
        },
        "spec": {"containers": [{"name": "app", "image": "nginx:1.25"}]},
    }
    missing_res = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "missing-volume-mounts-probe"},
        "spec": {
            "containers": [{"name": "app", "image": "nginx:1.25"}],
            "volumes": [{"name": "hostpath", "hostPath": {"path": "/tmp"}}],
        },
    }
    out = {}
    probes = [
        (
            "apparmor",
            "gs-restrict-apparmor-profiles",
            apparmor_res,
            "Giant Swarm kyverno-policies PR #505 known gap: CEL compares 'localhost/*' literally.",
        ),
        (
            "missing_field",
            "kp-ensure-readonly-hostpath",
            missing_res,
            "CEL validation reads container.volumeMounts without optional access; legacy passes.",
        ),
    ]
    for key, pid, resource, note in probes:
        res = by_id[pid]
        rep = repeat_outcomes(resource, res["legacy_doc"], res["cel_doc"], repeats=2)
        if key == "apparmor":
            reproduced = bool(
                rep["consistent"]
                and rep["legacy_decision"] == "allow"
                and rep["cel_decision"] == "deny"
            )
        else:
            cel_msgs = " ".join(m for run in rep["cel"] for m in run["messages"])
            reproduced = bool(
                rep["consistent"]
                and rep["legacy_decision"] == "allow"
                and rep["cel_decision"] == "error"
                and "no such key: volumeMounts" in cel_msgs
            )
        out[key] = {
            "policy_pair_id": pid,
            "policy_name": res["pair"]["policy_name"],
            "source": res["pair"]["source"],
            "note": note,
            "resource": resource,
            "repetitions_per_cli": 2,
            "legacy": {
                "decision": rep["legacy_decision"],
                "statuses": rep["legacy"][0]["statuses"],
                "messages": rep["legacy"][0]["messages"],
                "runs": [
                    {"run": r["run"], "decision": r["decision"], "statuses": r["statuses"]}
                    for r in rep["legacy"]
                ],
            },
            "cel": {
                "decision": rep["cel_decision"],
                "statuses": rep["cel"][0]["statuses"],
                "messages": rep["cel"][0]["messages"],
                "runs": [
                    {"run": r["run"], "decision": r["decision"], "statuses": r["statuses"]}
                    for r in rep["cel"]
                ],
            },
            "repetitions_consistent": rep["consistent"],
            "reproduced": reproduced,
            "observed": (
                f"legacy={rep['legacy_decision']} "
                f"cel={rep['cel_decision']} "
                f"cel_statuses={rep['cel'][0]['statuses']}"
            ),
        }
    # Honest secondary observation: namespaceObject is absent in offline CLI runs.
    res = by_id.get("kp-disallow-default-namespace")
    if res:
        probe = {
            "apiVersion": "v1",
            "kind": "Pod",
            "metadata": {"name": "default-namespace-probe"},
            "spec": {"containers": [{"name": "app", "image": "nginx:1.25"}]},
        }
        rep = repeat_outcomes(probe, res["legacy_doc"], res["cel_doc"], repeats=2)
        out["additional_offline_namespace_observation"] = {
            "policy_pair_id": "kp-disallow-default-namespace",
            "note": (
                "Offline CLI has no namespaceObject, so the CEL form errors on every resource; "
                "this is a CLI-vs-admission environment difference and is NOT counted as a "
                "policy-logic difference."
            ),
            "legacy_decision": rep["legacy_decision"],
            "cel_decision": rep["cel_decision"],
            "cel_messages": rep["cel"][0]["messages"][:1],
            "reproduced": rep["consistent"],
        }
    return out


def prior_art_check() -> dict:
    return {
        "equivalent_tool_found": False,
        "checked": [
            {
                "surface": "Kyverno CLI 1.19.2/1.20.0 commands (version, apply, test)",
                "finding": (
                    "kyverno test evaluates hand-written expectations; kyverno apply evaluates "
                    "one policy file against resources. Neither generates boundary resources nor "
                    "diffs legacy vs CEL forms, and 1.20 rejects legacy ClusterPolicy."
                ),
            },
            {
                "surface": "kyverno/policies release-1.19 and main repositories",
                "finding": (
                    "Policies include .kyverno-test cases and chainsaw tests, but no equivalent "
                    "differential generator comparing legacy and ValidatingPolicy decisions."
                ),
            },
            {
                "surface": "Proposal prior art: Giant Swarm PR #505, Hexabase CEL failurePolicy "
                "Ignore post, Kyverno #18047, homelab shadow run PR #269",
                "finding": (
                    "Prior art is manual migration/audit or hand-written tests; PR #269 was "
                    "reported as no real differences in 36h but was unreachable (404) during "
                    "proposal research. No bundled equivalence tool identified."
                ),
            },
        ],
        "conclusion": (
            "Within this bounded search no Kyverno-shipped equivalent differential tool was "
            "found; kyverno test is complementary (it runs cases, policytwin generates them)."
        ),
    }


def write_findings_md(
    path: Path,
    tools: dict,
    coverage: dict,
    eval_summary: dict,
    minimized: list[dict],
    cited: dict,
    prior: dict,
) -> None:
    lines = []
    lines.append("# policytwin findings")
    lines.append("")
    lines.append("Generated deterministically by `experiments/run_experiment.py`.")
    lines.append("")
    lines.append("## Pinned tools and corpus")
    lines.append("")
    lines.append(
        f"- Legacy CLI: Kyverno `{tools['tools']['legacy']['version']}` "
        f"({tools['tools']['legacy']['binary']}, sha256 "
        f"`{tools['tools']['legacy']['binary_sha256'][:16]}…`)"
    )
    lines.append(
        f"- CEL CLI: Kyverno `{tools['tools']['cel']['version']}` "
        f"({tools['tools']['cel']['binary']}, sha256 "
        f"`{tools['tools']['cel']['binary_sha256'][:16]}…`)"
    )
    lines.append(
        f"- Policy pairs: {coverage['total_pairs']} "
        f"(kyverno/policies release-1.19 legacy+VPol pairs and Giant Swarm "
        f"kyverno-policies rendered legacy+VPol pairs)."
    )
    lines.append(
        f"- Pairs with both forms evaluated offline: "
        f"{coverage['pairs_both_forms_ok']}/{coverage['total_pairs']}."
    )
    lines.append(
        f"- Generated resources: {coverage['total_resources']} across "
        f"{coverage['pairs_with_resources']} pairs; category pair counts: "
        + ", ".join(f"{k}={v}" for k, v in sorted(coverage["pairs_with_category"].items()))
        + "."
    )
    lines.append("")
    lines.append("## Raw differential evaluation")
    lines.append("")
    lines.append(
        f"- Pairs with at least one decision difference: "
        f"{eval_summary['pairs_with_differences']} / "
        f"{eval_summary['pairs_both_forms_ok']} evaluated pairs."
    )
    lines.append(
        f"- Differing resource observations: {eval_summary['difference_observations']} "
        f"(legacy vs CEL outcomes: "
        + ", ".join(f"{k}={v}" for k, v in sorted(eval_summary["decision_pair_counts"].items()))
        + ")."
    )
    lines.append(
        "- Offline CLI caveats: context-dependent policies that call `resource.Get` or use "
        "image data produce CEL errors unrelated to policy logic; `namespaceObject` is absent "
        "in offline CLI runs (`disallow-default-namespace` errors on every resource). Those "
        "observations are reported but not used to claim policy-logic differences."
    )
    lines.append("")
    lines.append("## Cited findings")
    lines.append("")
    for key, label in (
        ("apparmor", "AppArmor difference"),
        ("missing_field", "Missing-field error"),
    ):
        c = cited[key]
        lines.append(f"### {label}: {'reproduced' if c['reproduced'] else 'not reproduced'}")
        lines.append("")
        lines.append(f"- Pair: `{c['policy_pair_id']}` ({c['source']})")
        lines.append(
            f"- Observed: `{c['observed']}` (2/2 runs per CLI consistent: "
            f"{c['repetitions_consistent']})"
        )
        if c["cel"]["messages"]:
            lines.append(f"- CEL message: `{c['cel']['messages'][0][:220]}`")
        lines.append(f"- Note: {c['note']}")
        lines.append("")
    lines.append("## Minimized decision differences")
    lines.append("")
    lines.append(
        "Each row was shrunk with a greedy 1-minimal deleter and re-evaluated twice per "
        "pinned CLI (2/2 consistent). Exported `kyverno test` cases live under "
        "`cases/<id>/` and are verified with the matching pinned CLI."
    )
    lines.append("")
    lines.append("| id | pair | legacy | CEL | repeats | kyverno test (legacy/CEL) |")
    lines.append("|---|---|---|---|---|---|")
    for d in minimized:
        kt = d.get("kyverno_test", {})
        lines.append(
            f"| `{d['id']}` | `{d['policy_name']}` | {d['legacy_decision']} | "
            f"{d['cel_decision']} | "
            f"{len(d['repetitions']['legacy'])}/{len(d['repetitions']['cel'])} "
            f"({'consistent' if d['repetitions_consistent'] else 'INCONSISTENT'}) | "
            f"{'pass' if kt.get('legacy_passed') else 'FAIL'}/"
            f"{'pass' if kt.get('cel_passed') else 'FAIL'} |"
        )
    lines.append("")
    for d in minimized:
        lines.append(f"### `{d['id']}` — `{d['policy_name']}`")
        lines.append("")
        lines.append(f"- Source: {d['source']} / policy pair `{d['policy_pair_id']}`")
        lines.append(f"- Original generated resource: `{d['candidate_resource']}`")
        lines.append(f"- Decisions: legacy `{d['legacy_decision']}`, CEL `{d['cel_decision']}`")
        lines.append(f"- Root cause: {d['root_cause']}")
        lines.append(f"- Minimal YAML: `{d['case_dir']}/resource.yaml`")
        lines.append("```yaml")
        lines.append(d["minimized_yaml"].rstrip())
        lines.append("```")
        lines.append("")
    lines.append("## Prior-art / equivalent-tool check")
    lines.append("")
    lines.append(prior["conclusion"])
    for item in prior["checked"]:
        lines.append(f"- {item['surface']}: {item['finding']}")
    lines.append("")
    lines.append("## Limitations")
    lines.append("")
    lines.append(
        "- Evaluation is CLI/offline only (no Kubernetes API server or admission webhook); "
        "CLI-vs-admission differences are documented above."
    )
    lines.append(
        "- The corpus is a pinned snapshot (kyverno/policies release-1.19 and Giant Swarm "
        "main 2026-12-27); policies that changed between legacy and CEL snapshots may include "
        "intentional rewrites as well as migration bugs."
    )
    lines.append(
        "- Minimized repros are minimal for the pinned CLI evaluators, not necessarily valid "
        "full Kubernetes objects (e.g. a hostPath volume may be shrunk to `{}`)."
    )
    lines.append(
        "- The minimized set is a representative subset of all raw differing pairs; raw "
        "counts include policies whose CEL expression requires cluster context."
    )
    lines.append(
        "- Giant Swarm PR #505 was reported by the GitHub API as `open` with `merged_at: null` "
        "on 2026-12-27, while the pinned main snapshot already contains `.cel.yaml` templates; "
        "we cite the PR body's documented AppArmor gap and reproduce it against main."
    )
    lines.append("")
    path.write_text("\n".join(lines) + "\n")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reports-dir", default=str(ROOT / "reports"))
    ap.add_argument("--cases-dir", default=str(ROOT / "cases"))
    ap.add_argument("--workers", type=int, default=8)
    ap.add_argument("--max-minimized", type=int, default=14)
    args = ap.parse_args()
    reports_dir = Path(args.reports_dir)
    cases_dir = Path(args.cases_dir)
    reports_dir.mkdir(parents=True, exist_ok=True)

    tools = build_tool_versions()
    (reports_dir / "tool_versions.json").write_text(json.dumps(tools, indent=2) + "\n")

    pairs = list(iter_pairs())
    results = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for res in ex.map(process_pair, pairs):
            results.append(res)
    results.sort(key=lambda r: r["pair"]["id"])

    # ---- coverage.json
    cat_resource_counts: Counter = Counter()
    pairs_with_cat: Counter = Counter()
    pairs_all_four = 0
    total_resources = 0
    pairs_with_resources = 0
    coverage_pairs = []
    both_ok = 0
    for res in results:
        pair = res["pair"]
        ev = res["eval"]
        ok_l = ev["legacy"]["ok"]
        ok_c = ev["cel"]["ok"]
        if ok_l and ok_c:
            both_ok += 1
        cats_present = set()
        for r in res["resources"]:
            for c in r["categories"]:
                cat_resource_counts[c] += 1
                cats_present.add(c)
        for c in cats_present:
            pairs_with_cat[c] += 1
        if {
            "missing_fields",
            "boundary_values",
            "init_containers",
            "workload_kinds",
        } <= cats_present:
            pairs_all_four += 1
        nres = len(res["resources"])
        total_resources += nres
        if nres:
            pairs_with_resources += 1
        coverage_pairs.append(
            {
                "id": pair["id"],
                "source": pair["source"],
                "policy_name": pair["policy_name"],
                "legacy_ok": ok_l,
                "cel_ok": ok_c,
                "kinds": res["generation"]["kinds"],
                "extracted_path_count": res["generation"]["extracted_path_count"],
                "extracted_paths": res["generation"]["extracted_paths"],
                "covered_paths_count": res["generation"]["covered_paths_count"],
                "resources_count": nres,
                "categories_present": sorted(cats_present),
                "category_counts": res["generation"]["categories"],
                "differences_count": len(res["differences"]),
                "legacy_resources_evaluated": len(ev["legacy_results"]),
                "cel_resources_evaluated": len(ev["cel_results"]),
            }
        )
    coverage = {
        "schema": 1,
        "total_pairs": len(results),
        "pairs_both_forms_ok": both_ok,
        "pairs_with_resources": pairs_with_resources,
        "total_resources": total_resources,
        "pairs_with_category": dict(sorted(pairs_with_cat.items())),
        "pairs_with_all_four_categories": pairs_all_four,
        "category_resource_counts": dict(sorted(cat_resource_counts.items())),
        "pairs": coverage_pairs,
    }
    (reports_dir / "coverage.json").write_text(json.dumps(coverage, indent=2) + "\n")

    # ---- evaluation.json + pairs.csv
    eval_pairs = []
    decision_pair_counts: Counter = Counter()
    diff_pairs = 0
    diff_obs = 0
    for res in results:
        pair = res["pair"]
        ev = res["eval"]
        if res["differences"]:
            diff_pairs += 1
        diff_obs += len(res["differences"])
        for d in res["differences"]:
            decision_pair_counts[f"{d['legacy_decision']}->{d['cel_decision']}"] += 1
        eval_pairs.append(
            {
                "id": pair["id"],
                "source": pair["source"],
                "policy_name": pair["policy_name"],
                "legacy_ok": ev["legacy"]["ok"],
                "cel_ok": ev["cel"]["ok"],
                "legacy_batch_error": ev["legacy"]["batch_error"],
                "cel_batch_error": ev["cel"]["batch_error"],
                "resources_count": len(res["resources"]),
                "legacy_outcomes": {
                    name: out["decision"] for name, out in ev["legacy_results"].items()
                },
                "cel_outcomes": {name: out["decision"] for name, out in ev["cel_results"].items()},
                "differences": res["differences"],
            }
        )
    eval_summary = {
        "pairs_total": len(results),
        "pairs_both_forms_ok": both_ok,
        "pairs_with_differences": diff_pairs,
        "difference_observations": diff_obs,
        "decision_pair_counts": dict(sorted(decision_pair_counts.items())),
    }
    (reports_dir / "evaluation.json").write_text(
        json.dumps({"schema": 1, "summary": eval_summary, "pairs": eval_pairs}, indent=2) + "\n"
    )
    with (reports_dir / "pairs.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "id",
                "source",
                "policy_name",
                "legacy_ok",
                "cel_ok",
                "resources_count",
                "extracted_path_count",
                "covered_path_count",
                "categories_present",
                "differences_count",
            ]
        )
        for cp in coverage_pairs:
            w.writerow(
                [
                    cp["id"],
                    cp["source"],
                    cp["policy_name"],
                    cp["legacy_ok"],
                    cp["cel_ok"],
                    cp["resources_count"],
                    cp["extracted_path_count"],
                    cp["covered_paths_count"],
                    "|".join(cp["categories_present"]),
                    cp["differences_count"],
                ]
            )

    # ---- cited probes
    by_id = {res["pair"]["id"]: res for res in results}
    cited = write_cited_findings(by_id)
    (reports_dir / "cited_findings.json").write_text(json.dumps(cited, indent=2) + "\n")

    # ---- select + minimize + repeat + export
    selected = select_differences(results, args.max_minimized)
    minimized_raw = []
    with concurrent.futures.ThreadPoolExecutor(max_workers=args.workers) as ex:
        for item in ex.map(minimize_selected, selected):
            minimized_raw.append(item)
    # preserve selection order
    order = {(c["pair"]["id"], c["diff"]["resource"]): i for i, c in enumerate(selected)}
    minimized_raw.sort(
        key=lambda x: order[(x["candidate"]["pair"]["id"], x["candidate"]["diff"]["resource"])]
    )

    if cases_dir.exists():
        shutil.rmtree(cases_dir)
    cases_dir.mkdir(parents=True)

    minimized = []
    for i, item in enumerate(minimized_raw, start=1):
        cand = item["candidate"]
        pair = cand["pair"]
        rep = item["repetitions"]
        minres = item["minimize"]["minimized"]
        slug = _slugify(f"{pair['policy_name']}-{cand['resource_meta']['name']}")[:64]
        case_id = f"d{i:02d}-{slug}"
        export_info = write_kyverno_test_case(
            case_id,
            minres,
            cand["legacy_doc"],
            cand["cel_doc"],
            rep["legacy"][0]["raw"],
            rep["cel"][0]["raw"],
            cases_dir,
            verify=True,
        )
        record = {
            "id": case_id,
            "policy_pair_id": pair["id"],
            "policy_name": pair["policy_name"],
            "source": pair["source"],
            "legacy_api_version": pair["legacy"]["api_version"],
            "cel_api_version": pair["cel"]["api_version"],
            "legacy_source_path": pair["legacy"]["source_path"],
            "cel_source_path": pair["cel"]["source_path"],
            "candidate_resource": cand["resource_meta"]["name"],
            "categories": cand["resource_meta"]["categories"],
            "trigger_paths": cand["resource_meta"]["trigger_paths"],
            "cited": cand["cited"],
            "minimized_resource": minres,
            "minimized_yaml": resource_to_yaml(minres),
            "shrink_steps": item["minimize"]["shrink_steps"],
            "cache_calls": item["minimize"]["cache_calls"],
            "legacy_decision": rep["legacy_decision"],
            "cel_decision": rep["cel_decision"],
            "legacy_statuses": rep["legacy"][0]["statuses"],
            "cel_statuses": rep["cel"][0]["statuses"],
            "legacy_messages": rep["legacy"][0]["messages"],
            "cel_messages": rep["cel"][0]["messages"],
            "legacy_raw": rep["legacy"][0]["raw"],
            "cel_raw": rep["cel"][0]["raw"],
            "repeats_per_cli": 2,
            "repetitions": {
                "legacy": [
                    {
                        "run": r["run"],
                        "decision": r["decision"],
                        "statuses": r["statuses"],
                        "messages": r["messages"],
                    }
                    for r in rep["legacy"]
                ],
                "cel": [
                    {
                        "run": r["run"],
                        "decision": r["decision"],
                        "statuses": r["statuses"],
                        "messages": r["messages"],
                    }
                    for r in rep["cel"]
                ],
            },
            "repetitions_consistent": rep["consistent"],
            "case_dir": str(Path(export_info["case_dir"]).relative_to(ROOT)),
            "kyverno_test": export_info.get("kyverno_test", {}),
            "root_cause": root_cause_for(pair, {"resource": minres["kind"]}, minimized=minres),
        }
        minimized.append(record)

    diffs_report = {
        "schema": 1,
        "selected_count": len(minimized),
        "all_repetitions_consistent": all(d["repetitions_consistent"] for d in minimized),
        "diffs": minimized,
    }
    (reports_dir / "diffs.json").write_text(json.dumps(diffs_report, indent=2) + "\n")
    with (reports_dir / "diffs.csv").open("w", newline="") as f:
        w = csv.writer(f)
        w.writerow(
            [
                "id",
                "policy_pair_id",
                "policy_name",
                "source",
                "cited",
                "minimized_kind",
                "legacy_decision",
                "cel_decision",
                "legacy_statuses",
                "cel_statuses",
                "legacy_message",
                "cel_message",
                "repeat_legacy_1",
                "repeat_legacy_2",
                "repeat_cel_1",
                "repeat_cel_2",
                "repetitions_consistent",
                "legacy_kyverno_test_passed",
                "cel_kyverno_test_passed",
                "case_dir",
                "root_cause",
            ]
        )
        for d in minimized:
            w.writerow(
                [
                    d["id"],
                    d["policy_pair_id"],
                    d["policy_name"],
                    d["source"],
                    d["cited"],
                    d["minimized_resource"]["kind"],
                    d["legacy_decision"],
                    d["cel_decision"],
                    "|".join(d["legacy_statuses"]),
                    "|".join(d["cel_statuses"]),
                    d["legacy_messages"][0] if d["legacy_messages"] else "",
                    d["cel_messages"][0] if d["cel_messages"] else "",
                    d["repetitions"]["legacy"][0]["decision"],
                    d["repetitions"]["legacy"][1]["decision"],
                    d["repetitions"]["cel"][0]["decision"],
                    d["repetitions"]["cel"][1]["decision"],
                    d["repetitions_consistent"],
                    d["kyverno_test"].get("legacy_passed", False),
                    d["kyverno_test"].get("cel_passed", False),
                    d["case_dir"],
                    d["root_cause"],
                ]
            )

    prior = prior_art_check()
    (reports_dir / "prior_art_check.json").write_text(json.dumps(prior, indent=2) + "\n")
    write_findings_md(
        reports_dir / "findings.md",
        tools,
        coverage,
        eval_summary,
        minimized,
        cited,
        prior,
    )
    print(
        json.dumps(
            {
                "pairs": len(results),
                "pairs_both_ok": both_ok,
                "pairs_with_differences": diff_pairs,
                "difference_observations": diff_obs,
                "minimized": len(minimized),
                "apparmor_reproduced": cited["apparmor"]["reproduced"],
                "missing_field_reproduced": cited["missing_field"]["reproduced"],
                "all_repetitions_consistent": diffs_report["all_repetitions_consistent"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    sys.exit(main())
