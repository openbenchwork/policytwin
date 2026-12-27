#!/usr/bin/env python3
"""Build the checked-in, pinned policy-pair corpus from local pinned clones.

Sources (fetched into ignored .runtime by setup scripts):
  * kyverno/policies branch release-1.19, commit 693ea0215f96347dbd71203e6d1a824efd12f7c8
    legacy ClusterPolicy validation rules paired by metadata.name with
    ValidatingPolicy CEL rules in the same commit.
  * giantswarm/kyverno-policies main, commit 36e048aac35e1d6a445c43b6952125f486a2c4d8
    rendered with helm 3.22.2 from the chart with policyType=ClusterPolicy
    (legacy) and policyType=ValidatingPolicy (CEL), matched by metadata.name.

The output is checked in so evaluation is reproducible offline from the repo.
"""

from __future__ import annotations

import argparse
import glob
import json
import shutil
import subprocess
import sys
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[1]

KYVERNO_COMMIT = "693ea0215f96347dbd71203e6d1a824efd12f7c8"
KYVERNO_REF = "release-1.19"
KYVERNO_REPO = "https://github.com/kyverno/policies"
GS_COMMIT = "36e048aac35e1d6a445c43b6952125f486a2c4d8"
GS_REF = "main"
GS_REPO = "https://github.com/giantswarm/kyverno-policies"


def _load_docs(path: Path):
    try:
        return [d for d in yaml.safe_load_all(path.read_text()) if isinstance(d, dict)]
    except Exception:
        return []


def _is_legacy_validation(doc: dict) -> bool:
    if doc.get("kind") != "ClusterPolicy":
        return False
    rules = doc.get("spec", {}).get("rules") or []
    if not rules:
        return False
    for rule in rules:
        validate = rule.get("validate")
        if "cel" in (validate or {}) or "celPreconditions" in rule:
            return False
    return any("validate" in r for r in rules)


def _is_vpol(doc: dict) -> bool:
    return doc.get("kind") == "ValidatingPolicy" and bool(doc.get("spec", {}).get("validations"))


def extract_kyverno_pairs(repo: Path):
    legacy: dict[str, tuple[str, dict]] = {}
    cel: dict[str, tuple[str, dict]] = {}
    skip_dirs = (
        "/.chainsaw",
        "/.kyverno-test",
        "artifacthub",
        "kustomization",
        "_step-templates",
        ".github",
    )
    for p_str in sorted(glob.glob(str(repo / "**" / "*.yaml"), recursive=True)):
        p = Path(p_str)
        rel = p.relative_to(repo).as_posix()
        if any(x in "/" + rel for x in skip_dirs):
            continue
        for doc in _load_docs(p):
            name = (doc.get("metadata") or {}).get("name")
            if not name:
                continue
            if _is_legacy_validation(doc):
                legacy.setdefault(name, (rel, doc))
            elif _is_vpol(doc):
                cel.setdefault(name, (rel, doc))
    pairs = []
    for name in sorted(set(legacy) & set(cel)):
        lrel, ldoc = legacy[name]
        crel, cdoc = cel[name]
        pairs.append(
            {
                "id": f"kp-{name}",
                "source": "kyverno-policies",
                "policy_name": name,
                "legacy": {
                    "yaml": ldoc,
                    "source_path": f"kyverno/policies@{KYVERNO_REF}:{lrel}",
                    "api_version": ldoc.get("apiVersion"),
                },
                "cel": {
                    "yaml": cdoc,
                    "source_path": f"kyverno/policies@{KYVERNO_REF}:{crel}",
                    "api_version": cdoc.get("apiVersion"),
                },
            }
        )
    return pairs


def render_giantswarm(runtime: Path, repo: Path):
    helm = runtime / "bin" / "helm"
    if not helm.exists():
        raise SystemExit(f"helm binary missing at {helm}; see docs/methodology.md")
    chart = repo / "helm" / "kyverno-policies" / "charts" / "kyverno-policies"
    out = {}
    for kind, flag in (("legacy", "ClusterPolicy"), ("cel", "ValidatingPolicy")):
        cmd = [
            str(helm),
            "template",
            "gs",
            str(chart),
            "--set",
            f"policyType={flag}",
            "--set",
            "podSecurityStandard=restricted",
        ]
        proc = subprocess.run(cmd, check=True, capture_output=True, text=True)
        dest = runtime / "rendered" / f"gs-{kind}.yaml"
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(proc.stdout)
        docs = {}
        for doc in proc.stdout.split("\n---\n"):
            for d in yaml.safe_load_all(doc):
                if isinstance(d, dict) and d.get("kind") in ("ClusterPolicy", "ValidatingPolicy"):
                    n = (d.get("metadata") or {}).get("name")
                    if n:
                        docs[n] = d
        out[kind] = docs
    return out


def extract_gs_pairs(runtime: Path, repo: Path):
    rendered = render_giantswarm(runtime, repo)
    pairs = []
    for name in sorted(set(rendered["legacy"]) & set(rendered["cel"])):
        ldoc = rendered["legacy"][name]
        cdoc = rendered["cel"][name]
        if not _is_legacy_validation(ldoc) or not _is_vpol(cdoc):
            continue
        pairs.append(
            {
                "id": f"gs-{name}",
                "source": "giantswarm-kyverno-policies",
                "policy_name": name,
                "legacy": {
                    "yaml": ldoc,
                    "source_path": (
                        f"giantswarm/kyverno-policies@{GS_REF}:helm/kyverno-policies/"
                        f"charts/kyverno-policies/templates (policyType=ClusterPolicy)"
                    ),
                    "api_version": ldoc.get("apiVersion"),
                },
                "cel": {
                    "yaml": cdoc,
                    "source_path": (
                        f"giantswarm/kyverno-policies@{GS_REF}:helm/kyverno-policies/"
                        f"charts/kyverno-policies/templates (policyType=ValidatingPolicy)"
                    ),
                    "api_version": cdoc.get("apiVersion"),
                },
            }
        )
    return pairs


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime", default=str(ROOT / ".runtime"))
    ap.add_argument("--out", default=str(ROOT / "policies"))
    args = ap.parse_args()
    runtime = Path(args.runtime)
    out = Path(args.out)
    kp_repo = runtime / "kpolicies-119"
    gs_repo = runtime / "gs-main"
    if not kp_repo.exists() or not gs_repo.exists():
        raise SystemExit("local pinned clones missing under .runtime; see docs/methodology.md")

    pairs = extract_kyverno_pairs(kp_repo) + extract_gs_pairs(runtime, gs_repo)

    # Clean generated policy files, preserve sources metadata if rewritten.
    for sub in ("kyverno-policies", "giantswarm-kyverno-policies"):
        d = out / sub
        if d.exists():
            shutil.rmtree(d)
        (d / "legacy").mkdir(parents=True)
        (d / "cel").mkdir(parents=True)

    corpus_pairs = []
    for pair in pairs:
        sub = pair["source"]
        fname = pair["policy_name"] + ".yaml"
        lp = out / sub / "legacy" / fname
        cp = out / sub / "cel" / fname
        lp.write_text(yaml.safe_dump(pair["legacy"]["yaml"], sort_keys=False, width=100))
        cp.write_text(yaml.safe_dump(pair["cel"]["yaml"], sort_keys=False, width=100))
        corpus_pairs.append(
            {
                "id": pair["id"],
                "source": pair["source"],
                "policy_name": pair["policy_name"],
                "legacy": {
                    "path": lp.relative_to(ROOT).as_posix(),
                    "source_path": pair["legacy"]["source_path"],
                    "api_version": pair["legacy"]["api_version"],
                },
                "cel": {
                    "path": cp.relative_to(ROOT).as_posix(),
                    "source_path": pair["cel"]["source_path"],
                    "api_version": pair["cel"]["api_version"],
                },
            }
        )

    corpus = {
        "schema": 1,
        "sources": {
            "kyverno-policies": {
                "repo": KYVERNO_REPO,
                "ref": KYVERNO_REF,
                "commit": KYVERNO_COMMIT,
                "license": "Apache-2.0",
            },
            "giantswarm-kyverno-policies": {
                "repo": GS_REPO,
                "ref": GS_REF,
                "commit": GS_COMMIT,
                "license": "Apache-2.0",
                "render": (
                    "helm template --set policyType=ClusterPolicy|ValidatingPolicy "
                    "--set podSecurityStandard=restricted"
                ),
            },
        },
        "pair_count": len(corpus_pairs),
        "pairs": corpus_pairs,
    }
    (out / "corpus.json").write_text(json.dumps(corpus, indent=2) + "\n")
    counts = {}
    for p in corpus_pairs:
        counts[p["source"]] = counts.get(p["source"], 0) + 1
    print(f"wrote {len(corpus_pairs)} pairs: {counts}")


if __name__ == "__main__":
    sys.exit(main())
