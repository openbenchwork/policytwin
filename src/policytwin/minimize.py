"""Delta-debug a decision difference down to a minimal YAML resource."""

from __future__ import annotations

import copy
from collections.abc import Iterator
from typing import Any

from .runner import (
    CEL_CLI,
    LEGACY_CLI,
    OutcomeCache,
    evaluate_batch,
)

ROOT_PROTECTED = {"apiVersion", "kind"}
PROTECTED_KEYS = {"name", "image"}  # keep Kubernetes containers/volumes valid


def _is_container_dict(d: dict) -> bool:
    return "name" in d and "image" in d


def _yaml_size(obj: Any) -> int:
    return len(str(obj))


def _iter_deletions(obj: Any, path: tuple = ()) -> Iterator[tuple[tuple, Any]]:
    """Yield (path_to_delete, mutated_doc_slice) candidates in shallow-first order."""
    if isinstance(obj, dict):
        for key in list(obj.keys()):
            if not path and key in ROOT_PROTECTED:
                continue
            if key in PROTECTED_KEYS and (_is_container_dict(obj) or path):
                # Protect name/image in container dicts; elsewhere name is
                # protected only inside containers. Volumes work fine either way.
                if _is_container_dict(obj) or key == "name":
                    continue
            child_path = path + (key,)
            yield child_path, ("delete_key", key)
            yield from _iter_deletions(obj[key], child_path)
    elif isinstance(obj, list):
        for i in range(len(obj)):
            yield path + (i,), ("delete_index", i)
        for i, item in enumerate(obj):
            yield from _iter_deletions(item, path + (i,))


def _delete_at(doc: Any, path: tuple, action: tuple) -> Any:
    if not path:
        return None
    root = copy.deepcopy(doc)
    cur = root
    try:
        for step in path[:-1]:
            cur = cur[step]
    except (KeyError, IndexError, TypeError):
        return None
    last = path[-1]
    kind, key = action
    if kind == "delete_key":
        if isinstance(cur, dict) and key in cur:
            del cur[key]
        else:
            return None
    else:
        if isinstance(cur, list) and isinstance(last, int) and 0 <= last < len(cur):
            del cur[last]
        else:
            return None
    return root


def _valid_resource_shape(doc: dict) -> bool:
    if not isinstance(doc, dict):
        return False
    if not doc.get("apiVersion") or not doc.get("kind"):
        return False
    md = doc.get("metadata")
    if not isinstance(md, dict) or not md.get("name"):
        return False
    kind = doc.get("kind")
    spec = doc.get("spec")
    if kind == "Pod":
        if not isinstance(spec, dict):
            return False
        cont = spec.get("containers")
        return (
            isinstance(cont, list)
            and len(cont) > 0
            and all(isinstance(c, dict) and c.get("name") and c.get("image") for c in cont)
        )
    if kind in ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "Job"):
        if not isinstance(spec, dict):
            return False
        tmpl = spec.get("template") or {}
        ps = tmpl.get("spec") or {}
        cont = ps.get("containers")
        return (
            isinstance(cont, list)
            and len(cont) > 0
            and all(isinstance(c, dict) and c.get("name") and c.get("image") for c in cont)
        )
    if kind == "CronJob":
        if not isinstance(spec, dict):
            return False
        jt = ((spec.get("jobTemplate") or {}).get("spec") or {}).get("template") or {}
        cont = (jt.get("spec") or {}).get("containers")
        return (
            isinstance(cont, list)
            and len(cont) > 0
            and all(isinstance(c, dict) and c.get("name") and c.get("image") for c in cont)
        )
    if kind == "Service":
        return isinstance(spec, dict)
    return True


def minimize(cache: OutcomeCache, resource: dict, max_steps: int = 400) -> dict:
    """Greedy 1-minimal shrink: no single further deletion preserves the diff."""
    if not cache.differs(resource):
        raise ValueError("resource does not exhibit a decision difference")
    best = copy.deepcopy(resource)
    steps = 0
    changed = True
    while changed and steps < max_steps:
        changed = False
        for path, action in list(_iter_deletions(best)):
            if steps >= max_steps:
                break
            cand = _delete_at(best, path, action)
            if cand is None or not _valid_resource_shape(cand):
                continue
            steps += 1
            if cache.differs(cand):
                best = cand
                changed = True
                break
    return {"minimized": best, "shrink_steps": steps, "cache_calls": cache.calls}


def repeat_outcomes(resource: dict, legacy_doc: dict, cel_doc: dict, repeats: int = 2) -> dict:
    """Freshly evaluate a resource `repeats` times per pinned CLI."""
    out = {"legacy": [], "cel": []}
    for i in range(repeats):
        lres = evaluate_batch(LEGACY_CLI, legacy_doc, [resource])
        cres = evaluate_batch(CEL_CLI, cel_doc, [resource])
        name = resource["metadata"]["name"]
        out["legacy"].append(
            {
                "run": i + 1,
                "ok": lres["ok"],
                "decision": lres["results"][name]["decision"],
                "statuses": lres["results"][name]["statuses"],
                "messages": lres["results"][name]["messages"],
                "raw": lres["results"][name]["raw"],
            }
        )
        out["cel"].append(
            {
                "run": i + 1,
                "ok": cres["ok"],
                "decision": cres["results"][name]["decision"],
                "statuses": cres["results"][name]["statuses"],
                "messages": cres["results"][name]["messages"],
                "raw": cres["results"][name]["raw"],
            }
        )
    legacy_decisions = {r["decision"] for r in out["legacy"]}
    cel_decisions = {r["decision"] for r in out["cel"]}
    out["consistent"] = (
        len(legacy_decisions) == 1
        and len(cel_decisions) == 1
        and legacy_decisions != cel_decisions
        and "tool_error" not in (legacy_decisions | cel_decisions)
        and all(r["ok"] for r in out["legacy"] + out["cel"])
    )
    out["legacy_decision"] = out["legacy"][0]["decision"]
    out["cel_decision"] = out["cel"][0]["decision"]
    return out
