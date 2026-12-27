from __future__ import annotations

import json

import pytest
import yaml
from conftest import requires_clis

from policytwin.corpus import ROOT
from policytwin.export import _first_rule, expected_results_for, write_kyverno_test_case
from policytwin.runner import CEL_CLI, LEGACY_CLI, evaluate_batch, run_kyverno_test

VPol = {
    "apiVersion": "policies.kyverno.io/v1",
    "kind": "ValidatingPolicy",
    "metadata": {"name": "p"},
    "spec": {"validations": [{"expression": "true"}]},
}
CP = {
    "apiVersion": "kyverno.io/v1",
    "kind": "ClusterPolicy",
    "metadata": {"name": "p"},
    "spec": {"rules": [{"name": "r1", "validate": {"pattern": {}}}]},
}


def test_first_rule_names_vpol_and_legacy():
    assert _first_rule(VPol) == "validation"
    assert _first_rule(CP) == "r1"
    assert _first_rule({"kind": "ClusterPolicy", "spec": {}}) == "validation"


def test_expected_results_from_raw_and_fallback():
    resource = {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": "p1"}}
    raw = [
        {"policy": "p", "rule": "no-priv", "result": "fail"},
        {"policy": "p", "rule": "no-priv", "result": "fail"},
        {"policy": "p", "rule": "other", "result": "pass"},
    ]
    results = expected_results_for(CP, resource, raw)
    assert results == [
        {"policy": "p", "rule": "no-priv", "resources": ["p1"], "kind": "Pod", "result": "fail"},
        {"policy": "p", "rule": "other", "resources": ["p1"], "kind": "Pod", "result": "pass"},
    ]
    fallback = expected_results_for(CP, resource, [])
    assert fallback[0]["result"] == "pass"
    assert fallback[0]["rule"] == "r1"


@requires_clis
@pytest.mark.live
def test_export_manifest_roundtrip_and_live_kyverno_test(tmp_path):
    # tiny legacy/CEL pair: legacy denies via pattern, CEL allows
    legacy = {
        "apiVersion": "kyverno.io/v1",
        "kind": "ClusterPolicy",
        "metadata": {"name": "tiny"},
        "spec": {
            "validationFailureAction": "Enforce",
            "rules": [
                {
                    "name": "legacy-rule",
                    "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                    "validate": {
                        "message": "must be false",
                        "pattern": {"spec": {"containers": [{"name": "app"}]}},
                    },
                }
            ],
        },
    }
    cel = {
        "apiVersion": "policies.kyverno.io/v1",
        "kind": "ValidatingPolicy",
        "metadata": {"name": "tiny"},
        "spec": {
            "validationActions": ["Deny"],
            "matchConstraints": {
                "resourceRules": [
                    {
                        "apiGroups": [""],
                        "apiVersions": ["v1"],
                        "resources": ["pods"],
                        "operations": ["CREATE", "UPDATE"],
                    }
                ]
            },
            "validations": [{"expression": "object.metadata.name == 'tiny'", "message": "name"}],
        },
    }
    resource = {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": "other"},
        "spec": {"containers": [{"name": "app", "image": "nginx:1.25"}]},
    }
    lout = evaluate_batch(LEGACY_CLI, legacy, [resource])["results"]["other"]
    cout = evaluate_batch(CEL_CLI, cel, [resource])["results"]["other"]
    assert lout["decision"] == "allow" and cout["decision"] == "deny"
    info = write_kyverno_test_case(
        "tiny-case", resource, legacy, cel, lout["raw"], cout["raw"], tmp_path, verify=True
    )
    assert info["kyverno_test"] == {"legacy_passed": True, "cel_passed": True}
    manifest = yaml.safe_load((tmp_path / "tiny-case" / "legacy" / "kyverno-test.yaml").read_text())
    assert manifest["apiVersion"] == "cli.kyverno.io/v1alpha1"
    assert manifest["resources"] == ["../resource.yaml"]
    assert manifest["results"][0]["result"] == "pass"
    assert run_kyverno_test(LEGACY_CLI, tmp_path / "tiny-case" / "legacy")["ok"] is True


@requires_clis
@pytest.mark.live
def test_all_checked_in_exported_cases_pass_kyverno_test_live():
    diffs = json.loads((ROOT / "reports" / "diffs.json").read_text())["diffs"]
    assert len(diffs) >= 5
    for d in diffs:
        case_dir = ROOT / d["case_dir"]
        assert (case_dir / "resource.yaml").exists()
        assert (case_dir / "legacy" / "kyverno-test.yaml").exists()
        assert (case_dir / "cel" / "kyverno-test.yaml").exists()
        assert run_kyverno_test(LEGACY_CLI, case_dir / "legacy")["ok"], d["id"]
        assert run_kyverno_test(CEL_CLI, case_dir / "cel")["ok"], d["id"]
