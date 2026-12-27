"""Export minimized differences as kyverno test-compatible cases."""

from __future__ import annotations

from pathlib import Path

import yaml

from .runner import CEL_CLI, LEGACY_CLI, run_kyverno_test

RESULT_MAP = {
    "pass": "pass",
    "fail": "fail",
    "warn": "warn",
    "error": "error",
    "skip": "skip",
}


def _first_rule(policy_doc: dict) -> str:
    if policy_doc.get("kind") == "ValidatingPolicy":
        return "validation"
    rules = (policy_doc.get("spec") or {}).get("rules") or []
    if rules and isinstance(rules[0], dict) and rules[0].get("name"):
        return rules[0]["name"]
    return "validation"


def expected_results_for(policy_doc: dict, resource: dict, raw: list[dict]) -> list[dict]:
    kind = resource["kind"]
    name = resource["metadata"]["name"]
    entries = []
    seen = set()
    for r in raw:
        result = RESULT_MAP.get(str(r.get("result")))
        if not result:
            continue
        key = (r.get("policy"), r.get("rule"), result)
        if key in seen:
            continue
        seen.add(key)
        entries.append(
            {
                "policy": r.get("policy") or policy_doc.get("metadata", {}).get("name"),
                "rule": r.get("rule") or _first_rule(policy_doc),
                "resources": [name],
                "kind": kind,
                "result": result,
            }
        )
    if not entries:
        entries.append(
            {
                "policy": policy_doc.get("metadata", {}).get("name"),
                "rule": _first_rule(policy_doc),
                "resources": [name],
                "kind": kind,
                "result": "pass",
            }
        )
    return entries


def write_kyverno_test_case(
    case_id: str,
    resource: dict,
    legacy_doc: dict,
    cel_doc: dict,
    legacy_raw: list[dict],
    cel_raw: list[dict],
    cases_root: Path,
    verify: bool = True,
) -> dict:
    case_dir = cases_root / case_id
    legacy_dir = case_dir / "legacy"
    cel_dir = case_dir / "cel"
    for d in (case_dir, legacy_dir, cel_dir):
        d.mkdir(parents=True, exist_ok=True)
    (case_dir / "resource.yaml").write_text(yaml.safe_dump(resource, sort_keys=False, width=100))
    info = {"case_dir": str(case_dir), "resource": resource}
    for form, doc, raw, form_dir, cli in (
        ("legacy", legacy_doc, legacy_raw, legacy_dir, LEGACY_CLI),
        ("cel", cel_doc, cel_raw, cel_dir, CEL_CLI),
    ):
        (form_dir / "policy.yaml").write_text(yaml.safe_dump(doc, sort_keys=False, width=100))
        manifest = {
            "apiVersion": "cli.kyverno.io/v1alpha1",
            "kind": "Test",
            "metadata": {"name": f"{case_id}-{form}"},
            "policies": ["policy.yaml"],
            "resources": ["../resource.yaml"],
            "results": expected_results_for(doc, resource, raw),
        }
        (form_dir / "kyverno-test.yaml").write_text(
            yaml.safe_dump(manifest, sort_keys=False, width=100)
        )
        if verify:
            testres = run_kyverno_test(cli, form_dir)
            info[f"{form}_kyverno_test"] = testres
    if verify:
        info["kyverno_test"] = {
            "legacy_passed": info.get("legacy_kyverno_test", {}).get("ok", False),
            "cel_passed": info.get("cel_kyverno_test", {}).get("ok", False),
        }
    return info
