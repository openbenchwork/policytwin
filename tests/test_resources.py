from __future__ import annotations

from policytwin.corpus import iter_pairs
from policytwin.resources import (
    extract_features,
    generate_resources,
    kinds_from_vpol,
    resource_to_yaml,
    wildcard_literals,
)

FOUR = {"missing_fields", "boundary_values", "init_containers", "workload_kinds"}


def _pair_by_id(pair_id: str):
    for pair, legacy, cel in iter_pairs():
        if pair["id"] == pair_id:
            return pair, legacy, cel
    raise KeyError(pair_id)


def test_kinds_from_match_blocks_union():
    _, legacy, cel = _pair_by_id("gs-restrict-apparmor-profiles")
    features = extract_features(legacy, cel)
    assert {"Pod", "Deployment", "DaemonSet", "StatefulSet", "Job", "CronJob"} <= features.kinds
    # VPol matchConstraints resource names map to Kubernetes kinds.
    vpol_only = kinds_from_vpol(
        {
            "spec": {
                "matchConstraints": {
                    "resourceRules": [
                        {"resources": ["services", "ingresses", "pods/ephemeralcontainers"]}
                    ]
                }
            }
        }
    )
    assert vpol_only == {"Service", "Ingress", "Pod"}


def test_apparmor_paths_and_wildcard_literal_expansion():
    _, legacy, cel = _pair_by_id("gs-restrict-apparmor-profiles")
    features = extract_features(legacy, cel)
    assert features.flags["apparmor_annotation"]
    assert features.flags["apparmor_profile"]
    assert any("appArmorProfile" in p for p in features.paths)
    assert "localhost/foo" in wildcard_literals(features)
    resources = generate_resources(features)
    names = {r["name"] for r in resources}
    assert "apparmor-annotation-localhost-foo" in names
    assert "apparmor-profile-pod-unconfined" in names
    ann = next(r for r in resources if r["name"] == "apparmor-annotation-localhost-foo")
    val = ann["doc"]["metadata"]["annotations"][
        "container.apparmor.security.beta.kubernetes.io/app"
    ]
    assert val == "localhost/foo"


def test_hostpath_and_volume_mount_extraction():
    _, legacy, cel = _pair_by_id("kp-ensure-readonly-hostpath")
    features = extract_features(legacy, cel)
    assert features.flags["hostpath"]
    assert features.flags["volume_mounts"]
    assert any("volumeMounts" in p for p in features.paths | features.container_fields)
    resources = generate_resources(features)
    unmounted = next(r for r in resources if r["name"] == "hostpath-volume-unmounted")
    assert "missing_fields" in unmounted["categories"]
    assert unmounted["doc"]["spec"]["volumes"][0]["hostPath"]
    assert unmounted["doc"]["spec"]["containers"][0].get("volumeMounts") is None


def test_generation_covers_four_categories_for_many_pairs():
    pairs_with_all_four = 0
    total_resources = 0
    for _pair, legacy, cel in iter_pairs():
        features = extract_features(legacy, cel)
        resources = generate_resources(features)
        total_resources += len(resources)
        cats = {c for r in resources for c in r["categories"]}
        if FOUR <= cats:
            pairs_with_all_four += 1
        for r in resources:
            assert r["doc"]["metadata"]["name"]
            assert r["doc"]["kind"]
            assert r["categories"]
    assert pairs_with_all_four >= 40
    assert total_resources >= 1000


def test_generation_includes_workload_kinds_and_init_containers():
    _, legacy, cel = _pair_by_id("kp-require-ro-rootfs")
    features = extract_features(legacy, cel)
    resources = generate_resources(features)
    kinds = {r["doc"]["kind"] for r in resources}
    assert {"Pod", "Deployment", "Job", "CronJob", "StatefulSet"} <= kinds
    init_resources = [r for r in resources if "init_containers" in r["categories"]]
    assert init_resources
    init_doc = next(r for r in init_resources if r["name"] == "init-missing-securitycontext")
    assert init_doc["doc"]["spec"]["initContainers"][0]["name"] == "init"
    assert "securityContext" not in init_doc["doc"]["spec"]["initContainers"][0]
    workload = next(r for r in resources if r["name"] == "workload-cronjob-missing-probes")
    assert workload["doc"]["spec"]["jobTemplate"]["spec"]["template"]["spec"]["containers"]


def test_generation_is_deterministic_and_yaml_roundtrips():
    _, legacy, cel = _pair_by_id("kp-disallow-latest-tag")
    features = extract_features(legacy, cel)
    a = generate_resources(features)
    b = generate_resources(features)
    assert [resource_to_yaml(r["doc"]) for r in a] == [resource_to_yaml(r["doc"]) for r in b]
    assert "image: nginx:latest" in resource_to_yaml(
        next(r for r in a if r["name"] == "image-latest")["doc"]
    )


def test_services_and_ingresses_get_boundary_variants():
    pairs = {pair["id"]: (pair, legacy, cel) for pair, legacy, cel in iter_pairs()}
    ing_pair = pairs.get("kp-ingress-host-match-tls") or pairs["kp-unique-ingress-path"]
    features = extract_features(ing_pair[1], ing_pair[2])
    resources = generate_resources(features)
    names = {r["name"] for r in resources}
    assert "ingress-no-tls" in names or "ingress-with-tls" in names
