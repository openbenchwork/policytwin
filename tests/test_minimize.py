from __future__ import annotations

import copy

from policytwin.minimize import (
    _delete_at,
    _iter_deletions,
    _valid_resource_shape,
    minimize,
)


class FakeCache:
    """Predicate: difference exists iff metadata.annotations.keep == 'yes' and
    spec.containers[0] still exists with name/image."""

    def __init__(self):
        self.calls = 0

    def differs(self, doc: dict) -> bool:
        self.calls += 1
        md = doc.get("metadata") or {}
        ann = md.get("annotations") or {}
        return ann.get("keep") == "yes"


def _rich_doc() -> dict:
    return {
        "apiVersion": "v1",
        "kind": "Pod",
        "metadata": {
            "name": "p",
            "labels": {"a": "b"},
            "annotations": {"keep": "yes", "remove": "me"},
        },
        "spec": {
            "containers": [
                {"name": "app", "image": "nginx:1.25", "ports": [{"containerPort": 80}]}
            ],
            "hostNetwork": True,
            "volumes": [{"name": "v", "emptyDir": {}}],
        },
    }


def test_delete_at_removes_key_and_list_index():
    doc = _rich_doc()
    d1 = _delete_at(doc, ("metadata", "labels"), ("delete_key", "labels"))
    assert "labels" not in d1["metadata"]
    assert "labels" in doc["metadata"]  # original untouched
    d2 = _delete_at(doc, ("spec", "volumes", 0), ("delete_index", 0))
    assert d2["spec"]["volumes"] == []
    assert _delete_at(doc, (), ("delete_key", "x")) is None


def test_iter_deletions_protects_root_and_container_identity():
    doc = _rich_doc()
    actions = list(_iter_deletions(doc))
    paths = [p for p, _a in actions]
    assert () not in paths
    assert ("apiVersion",) not in paths
    assert ("kind",) not in paths
    assert ("metadata", "name") not in paths
    assert ("metadata", "annotations", "remove") in paths
    assert ("spec", "hostNetwork") in paths
    # list item path for container name protected, but ports removable
    assert ("spec", "containers", 0, "name") not in paths
    assert ("spec", "containers", 0, "image") not in paths
    assert ("spec", "containers", 0, "ports") in paths


def test_valid_resource_shape_requires_valid_pod_containers():
    good = _rich_doc()
    assert _valid_resource_shape(good)
    bad = copy.deepcopy(good)
    del bad["spec"]["containers"]
    assert not _valid_resource_shape(bad)
    bad2 = copy.deepcopy(good)
    bad2["spec"]["containers"] = []
    assert not _valid_resource_shape(bad2)
    bad3 = copy.deepcopy(good)
    bad3["spec"]["containers"][0].pop("image")
    assert not _valid_resource_shape(bad3)
    svc = {"apiVersion": "v1", "kind": "Service", "metadata": {"name": "s"}, "spec": {}}
    assert _valid_resource_shape(svc)


def test_minimize_shrinks_to_predicate_minimum():
    cache = FakeCache()
    result = minimize(cache, _rich_doc(), max_steps=200)
    minimized = result["minimized"]
    assert minimized["metadata"]["annotations"] == {"keep": "yes"}
    assert "labels" not in minimized["metadata"]
    assert minimized["spec"] == {"containers": [{"name": "app", "image": "nginx:1.25"}]}
    assert _valid_resource_shape(minimized)
    assert result["shrink_steps"] > 0
    assert cache.calls == result["cache_calls"]
    # 1-minimal: no remaining valid single deletion preserves the predicate
    import policytwin.minimize as m

    for path, action in m._iter_deletions(minimized):
        cand = m._delete_at(minimized, path, action)
        if cand is not None and _valid_resource_shape(cand):
            assert not cache.differs(cand)
