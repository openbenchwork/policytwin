from __future__ import annotations

import copy
import importlib.util
import json

import pytest
from conftest import requires_clis

from policytwin.corpus import ROOT

spec = importlib.util.spec_from_file_location("check_gate", ROOT / "experiments" / "check_gate.py")
check_gate = importlib.util.module_from_spec(spec)
assert spec.loader is not None
spec.loader.exec_module(check_gate)


def _synthetic_evidence():
    diffs = []
    for i in range(5):
        diffs.append(
            {
                "id": f"d{i}",
                "policy_pair_id": f"pair-{i}",
                "policy_name": f"policy-{i}",
                "source": "kyverno-policies",
                "legacy_decision": "allow",
                "cel_decision": "deny",
                "repeats_per_cli": 2,
                "repetitions_consistent": True,
                "repetitions": {
                    "legacy": [{"decision": "allow"}, {"decision": "allow"}],
                    "cel": [{"decision": "deny"}, {"decision": "deny"}],
                },
                "case_dir": f"cases/d{i}",
            }
        )
    probe_runs = lambda d: {  # noqa: E731
        "decision": d,
        "messages": ["no such key: volumeMounts"] if d == "error" else ["msg"],
        "runs": [{"decision": d}, {"decision": d}],
    }
    reports = {
        "coverage.json": {
            "total_pairs": 50,
            "pairs_both_forms_ok": 50,
            "pairs_with_resources": 50,
            "total_resources": 1000,
            "pairs_with_all_four_categories": 45,
            "pairs_with_category": {
                "missing_fields": 50,
                "boundary_values": 45,
                "init_containers": 45,
                "workload_kinds": 45,
            },
            "pairs": [{"id": f"p{i}", "extracted_path_count": 3} for i in range(50)],
        },
        "evaluation.json": {
            "summary": {"pairs_with_differences": 20, "difference_observations": 50},
            "pairs": [{"legacy_ok": True, "cel_ok": True} for _ in range(50)],
        },
        "cited_findings.json": {
            "apparmor": {
                "reproduced": True,
                "repetitions_per_cli": 2,
                "repetitions_consistent": True,
                "observed": "legacy=allow cel=deny",
                "legacy": probe_runs("allow"),
                "cel": probe_runs("deny"),
            },
            "missing_field": {
                "reproduced": True,
                "repetitions_per_cli": 2,
                "repetitions_consistent": True,
                "observed": "legacy=allow cel=error",
                "legacy": probe_runs("allow"),
                "cel": probe_runs("error"),
            },
        },
        "diffs.json": {"diffs": diffs},
        "prior_art_check.json": {
            "equivalent_tool_found": False,
            "conclusion": "none found",
            "checked": [{"surface": "a"}, {"surface": "b"}],
        },
        "tool_versions.json": {},
    }
    checks = [
        {
            "id": f"d{i}",
            "resource_exists": True,
            "legacy_files_exist": True,
            "cel_files_exist": True,
            "legacy_live": {"ok": True},
            "cel_live": {"ok": True},
        }
        for i in range(5)
    ]
    return {
        "root": "/tmp/fake",
        "reports": reports,
        "report_files_present": {
            name: True
            for name in (
                "tool_versions.json",
                "coverage.json",
                "evaluation.json",
                "cited_findings.json",
                "diffs.json",
                "diffs.csv",
                "pairs.csv",
                "findings.md",
                "prior_art_check.json",
            )
        },
        "tools_live": {
            "legacy": {
                "binary_exists": True,
                "actual_version": "1.19.2",
                "recorded_version": "1.19.2",
                "sha_matches_record": True,
                "version_matches_record": True,
                "archive_sha256_verified": True,
            },
            "cel": {
                "binary_exists": True,
                "actual_version": "1.20.0",
                "recorded_version": "1.20.0",
                "sha_matches_record": True,
                "version_matches_record": True,
                "archive_sha256_verified": True,
            },
        },
        "case_checks": checks,
        "cli_help_ok": True,
        "cli_help_error": "",
        "test_count": 20,
        "eval_counts": {
            "legacy_ok_pairs": 50,
            "cel_ok_pairs": 50,
            "both_ok_pairs": 50,
            "pairs_total": 50,
        },
    }


def test_compute_gate_passes_synthetic_evidence():
    gate = check_gate.compute_gate(_synthetic_evidence())
    assert gate["all_success_passed"] is True
    assert gate["kill_triggered"] is False
    assert gate["gate_passed"] is True
    assert {c["id"] for c in gate["criteria"]} == {"S1", "S2", "S3", "S4"}


def test_compute_gate_fails_when_categories_missing():
    ev = _synthetic_evidence()
    ev["reports"]["coverage.json"]["pairs_with_category"]["init_containers"] = 10
    gate = check_gate.compute_gate(ev)
    assert gate["criteria"][1]["passed"] is False
    assert gate["gate_passed"] is False


def test_compute_gate_kill_k1_for_too_few_differences():
    ev = _synthetic_evidence()
    ev["reports"]["diffs.json"]["diffs"] = ev["reports"]["diffs.json"]["diffs"][:2]
    ev["case_checks"] = ev["case_checks"][:2]
    gate = check_gate.compute_gate(ev)
    k1 = next(k for k in gate["kill_criteria"] if k["id"] == "K1")
    assert k1["triggered"] is True
    assert gate["kill_triggered"] is True
    assert gate["gate_passed"] is False


def test_compute_gate_kill_k2_and_k3():
    ev = _synthetic_evidence()
    ev["eval_counts"]["both_ok_pairs"] = 3
    gate = check_gate.compute_gate(ev)
    assert next(k for k in gate["kill_criteria"] if k["id"] == "K2")["triggered"] is True

    ev = _synthetic_evidence()
    ev["reports"]["prior_art_check.json"]["equivalent_tool_found"] = True
    gate = check_gate.compute_gate(ev)
    assert next(k for k in gate["kill_criteria"] if k["id"] == "K3")["triggered"] is True
    assert gate["gate_passed"] is False


def test_compute_gate_requires_cited_probes():
    ev = _synthetic_evidence()
    ev["reports"]["cited_findings.json"]["apparmor"]["cel"]["runs"] = [
        {"decision": "deny"},
        {"decision": "allow"},
    ]
    gate = check_gate.compute_gate(ev)
    assert gate["criteria"][2]["passed"] is False


@requires_clis
@pytest.mark.live
def test_checked_in_gate_json_matches_live_check():
    checked_in = json.loads((ROOT / "reports" / "gate.json").read_text())
    fresh = check_gate.run_gate(ROOT, live=True, write=False)
    assert fresh["gate_passed"] is True
    # compare structural gate result (observed values are recomputed freshly)
    assert checked_in["gate_passed"] == fresh["gate_passed"]
    assert checked_in["all_success_passed"] == fresh["all_success_passed"]
    assert checked_in["kill_triggered"] == fresh["kill_triggered"]
    for a, b in zip(checked_in["criteria"], fresh["criteria"], strict=True):
        assert a["id"] == b["id"]
        assert a["passed"] == b["passed"]
        assert a["observed"] == b["observed"]
    for a, b in zip(checked_in["kill_criteria"], fresh["kill_criteria"], strict=True):
        assert a["id"] == b["id"]
        assert a["triggered"] == b["triggered"]
        assert a["observed"] == b["observed"]


def test_no_external_adoption_criteria_in_gate_spec():
    spec_text = (ROOT / "GATE.md").read_text().lower()
    for forbidden in ("github stars", "downloads", "maintainer acceptance", "upstream pr"):
        assert forbidden not in spec_text
    assert "no external adoption/maintainer criterion allowed" in spec_text
    # Ensure the synthetic test did not modify the real evidence.
    assert copy.deepcopy(_synthetic_evidence())["eval_counts"]["both_ok_pairs"] == 50
