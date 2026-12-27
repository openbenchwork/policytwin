from __future__ import annotations

import copy

import pytest
import yaml
from conftest import requires_clis

from policytwin.corpus import iter_pairs
from policytwin.minimize import minimize, repeat_outcomes
from policytwin.resources import extract_features, generate_resources
from policytwin.runner import (
    CEL_CLI,
    LEGACY_CLI,
    OutcomeCache,
    evaluate_pair,
    tool_version,
)

pytestmark = pytest.mark.live

LEGACY_POLICY = {
    "apiVersion": "kyverno.io/v1",
    "kind": "ClusterPolicy",
    "metadata": {"name": "pt-test-priv"},
    "spec": {
        "validationFailureAction": "Enforce",
        "rules": [
            {
                "name": "no-priv",
                "match": {"any": [{"resources": {"kinds": ["Pod"]}}]},
                "validate": {
                    "message": "privileged not allowed",
                    "pattern": {
                        "spec": {"containers": [{"securityContext": {"privileged": "false"}}]}
                    },
                },
            }
        ],
    },
}

CEL_POLICY = {
    "apiVersion": "policies.kyverno.io/v1",
    "kind": "ValidatingPolicy",
    "metadata": {"name": "pt-test-priv"},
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
        "validations": [
            {
                "expression": (
                    "object.spec.containers.all(c, !has(c.securityContext) || "
                    "!has(c.securityContext.privileged) || !c.securityContext.privileged)"
                ),
                "message": "privileged not allowed",
            }
        ],
    },
}


def _pod(name: str, privileged: bool) -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {"name": name},
        "spec": {
            "containers": [
                {
                    "name": "app",
                    "image": "nginx:1.25",
                    "securityContext": {"privileged": privileged},
                }
            ]
        },
    }


@requires_clis
def test_pinned_cli_versions_live():
    legacy = tool_version(LEGACY_CLI)
    cel = tool_version(CEL_CLI)
    assert legacy["version"] == "1.19.2"
    assert (cel["version"] or "").lstrip("v") == "1.20.0"


@requires_clis
def test_evaluate_pair_priv_and_good_resources():
    ev = evaluate_pair(LEGACY_POLICY, CEL_POLICY, [_pod("bad", True), _pod("good", False)])
    assert ev["legacy"]["ok"] and ev["cel"]["ok"]
    assert ev["legacy_results"]["bad"]["decision"] == "deny"
    assert ev["cel_results"]["bad"]["decision"] == "deny"
    assert ev["legacy_results"]["good"]["decision"] == "allow"
    assert ev["cel_results"]["good"]["decision"] == "allow"
    assert ev["differences"] == []


@requires_clis
def test_evaluate_pair_reports_decision_difference():
    # CEL only checks containers; legacy foreach also checks initContainers.
    legacy_doc = copy.deepcopy(LEGACY_POLICY)
    legacy_doc["metadata"]["name"] = "pt-test-init"
    legacy_doc["spec"]["rules"][0]["validate"] = {
        "message": "no latest in any container",
        "foreach": [
            {
                "list": "request.object.spec.containers",
                "pattern": {"image": "!*:latest"},
            },
            {
                "list": "request.object.spec.initContainers",
                "pattern": {"image": "!*:latest"},
            },
        ],
    }
    cel_doc = copy.deepcopy(CEL_POLICY)
    cel_doc["metadata"]["name"] = "pt-test-init"
    cel_doc["spec"]["validations"] = [
        {
            "expression": "object.spec.containers.all(c, !c.image.endsWith(':latest'))",
            "message": "no latest",
        }
    ]
    res = _pod("init-latest", False)
    res["spec"]["initContainers"] = [{"name": "init", "image": "busybox:latest"}]
    ev = evaluate_pair(legacy_doc, cel_doc, [res])
    assert ev["legacy_results"]["init-latest"]["decision"] == "deny"
    assert ev["cel_results"]["init-latest"]["decision"] == "allow"
    assert len(ev["differences"]) == 1


@requires_clis
def test_public_pair_evaluation_finds_init_and_ephemeral_diffs():
    pair = next(p for p, _l, _c in iter_pairs() if p["id"] == "kp-disallow-latest-tag")
    from policytwin.corpus import load_pair

    legacy, cel = load_pair(pair)
    features = extract_features(legacy, cel)
    resources = generate_resources(features)
    ev = evaluate_pair(legacy, cel, [r["doc"] for r in resources])
    assert ev["legacy"]["ok"] and ev["cel"]["ok"]
    diff_names = {d["resource"] for d in ev["differences"]}
    assert "init-latest" in diff_names
    assert "ephemeral-latest" in diff_names


@requires_clis
def test_live_minimize_and_repeat_2_of_2():
    pair = next(p for p, _l, _c in iter_pairs() if p["id"] == "kp-validate-probes")
    from policytwin.corpus import load_pair

    legacy, cel = load_pair(pair)
    features = extract_features(legacy, cel)
    resources = generate_resources(features)
    candidate = next(
        r["doc"] for r in resources if r["name"] == "workload-deployment-missing-probes"
    )
    cache = OutcomeCache(legacy, cel)
    result = minimize(cache, candidate)
    assert result["shrink_steps"] >= 1
    assert len(str(result["minimized"])) < len(str(candidate))
    rep = repeat_outcomes(result["minimized"], legacy, cel, repeats=2)
    assert rep["consistent"] is True
    assert rep["legacy_decision"] != rep["cel_decision"]
    assert len(rep["legacy"]) == 2 and len(rep["cel"]) == 2
    # minimized YAML is valid YAML
    assert yaml.safe_load(yaml.safe_dump(result["minimized"]))
