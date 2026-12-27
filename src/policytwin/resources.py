"""Extract policy match blocks / field paths and generate boundary resources.

The generator is deliberately policy-agnostic: it never branches on a policy
name.  It derives workload kinds from both match blocks, extracts JSON-ish field
paths and string/number literals from legacy patterns, JMESPath conditions and
CEL expressions, then builds boundary resources (missing fields, boundary
values, init/ephemeral containers and workload kinds) around those paths.
"""

from __future__ import annotations

import copy
import json
import re
from dataclasses import dataclass, field
from typing import Any

import yaml

CONTAINER_ROLES = ("containers", "initContainers", "ephemeralContainers")

WORKLOAD_KINDS = [
    "Deployment",
    "DaemonSet",
    "StatefulSet",
    "ReplicaSet",
    "Job",
    "CronJob",
    "ReplicationController",
]

KIND_BY_RESOURCE = {
    "pods": "Pod",
    "deployments": "Deployment",
    "daemonsets": "DaemonSet",
    "statefulsets": "StatefulSet",
    "replicasets": "ReplicaSet",
    "replicationcontrollers": "ReplicationController",
    "jobs": "Job",
    "cronjobs": "CronJob",
    "services": "Service",
    "ingresses": "Ingress",
    "namespaces": "Namespace",
    "configmaps": "ConfigMap",
    "secrets": "Secret",
    "nodes": "Node",
    "persistentvolumeclaims": "PersistentVolumeClaim",
    "persistentvolumes": "PersistentVolume",
    "networkpolicies": "NetworkPolicy",
    "rolebindings": "RoleBinding",
    "clusterrolebindings": "ClusterRoleBinding",
    "roles": "Role",
    "clusterroles": "ClusterRole",
    "serviceaccounts": "ServiceAccount",
    "endpointslices": "EndpointSlice",
    "events": "Event",
    "poddisruptionbudgets": "PodDisruptionBudget",
    "horizontalpodautoscalers": "HorizontalPodAutoscaler",
    "resourcequotas": "ResourceQuota",
    "limitranges": "LimitRange",
    "leases": "Lease",
    "applications": "Application",
    "appprojects": "AppProject",
}

CRD_GROUP_BY_KIND = {
    "Application": ("argoproj.io", "v1alpha1"),
    "AppProject": ("argoproj.io", "v1alpha1"),
}

# Field-name heuristics used only to pick boundary values once a path exists.
_SECURITY_FIELDS = {
    "privileged",
    "allowprivilegeescalation",
    "readonlyrootfilesystem",
    "runasnonroot",
    "runasuser",
    "runasgroup",
    "procmount",
    "hostnetwork",
    "hostpid",
    "hostipc",
    "hostport",
    "hostpath",
    "capabilities.add",
    "capabilities.drop",
    "seccompprofile.type",
    "apparmorprofile.type",
    "automountserviceaccounttoken",
    "sysctls",
    "volumemounts.readonly",
    "readonly",
    "replicas",
    "priorityclassname",
    "namespace",
    "labels",
    "annotations",
    "image",
    "probes",
}


def _clean_key(key: Any) -> str:
    k = str(key).strip()
    while k[:1] in ("=", "(", "?"):
        k = k[1:]
    k = k.rstrip(")?")
    return k


def _join(tokens: list[str]) -> str:
    return ".".join(tokens).replace(".[]", "[]").replace("..", ".")


def _add_path(paths: set[str], raw: str) -> None:
    p = raw.strip().strip(".")
    p = re.sub(r"\[\]+(\[\])+", "[]", p)
    if p and not p.startswith(("request.", "variables.", "resource.")):
        paths.add(p)


def _walk_pattern(node: Any, tokens: list[str], paths: set[str], literals: set[Any]) -> None:
    if isinstance(node, dict):
        for k, v in node.items():
            key = _clean_key(k)
            if not key or key in ("message",):
                continue
            _walk_pattern(v, tokens + [key], paths, literals)
    elif isinstance(node, list):
        toks = list(tokens)
        if toks and not toks[-1].endswith("[]"):
            toks[-1] = toks[-1] + "[]"
        for item in node:
            _walk_pattern(item, toks, paths, literals)
    else:
        if tokens:
            paths.add(_join(tokens))
        if isinstance(node, (str, int, float, bool)):
            literals.add(str(node).lower() if isinstance(node, bool) else str(node))


def _expand_jmespath(raw: str) -> set[str]:
    """Expand a request.object JMESPath fragment into concrete field paths."""
    out: set[str] = set()

    # Handle bracket groups recursively: [a, b, c] alternatives and filters.
    def rec(s: str) -> None:
        m = re.search(r"\[([^\[\]]+)\]", s)
        if not m:
            cleaned = s.replace("][]", "[]").strip(".")
            if cleaned:
                out.add(cleaned)
            return
        content = m.group(1).strip()
        before = s[: m.start()]
        after = s[m.end() :]
        if "," in content and not content.startswith("?") and not content.startswith("@"):
            parts = [p.strip() for p in content.split(",") if p.strip()]
            for part in parts:
                rec(before + part + after)
        else:
            # Filter expression or plain index: collapse to [] but retain
            # identifiers referenced in the filter as child fields.
            rec(before + "[]" + after)
            if content.startswith("?"):
                for ident in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", content):
                    if ident not in ("length", "keys", "values", "to_string"):
                        base = before.rstrip(".") + "[]" if not before.endswith("[]") else before
                        out.add((base + "." + ident).replace(".[]", "[]"))

    rec(raw)
    return {p for p in out if p}


def _extract_jmespaths(text: str) -> set[str]:
    paths: set[str] = set()
    for m in re.finditer(r"request\.object\.", text):
        i = m.end()
        depth = 0
        buf = []
        while i < len(text):
            ch = text[i]
            if ch == "[":
                depth += 1
            elif ch == "]":
                depth = max(0, depth - 1)
            if depth == 0 and (ch.isspace() or ch in "|}"):
                break
            if ch in "\"'":
                break
            buf.append(ch)
            i += 1
        raw = "".join(buf).strip(".")
        if raw:
            paths |= _expand_jmespath(raw)
    return paths


def _extract_cel_paths(expr: str) -> tuple[set[str], set[str]]:
    paths: set[str] = set()
    container_fields: set[str] = set()
    for m in re.finditer(r"\bobject((?:\.\??[A-Za-z_][A-Za-z0-9_]*)+)", expr):
        raw = m.group(1).replace("?.", ".").replace("?", "").lstrip(".")
        if raw:
            paths.add(raw)
    # loop variables over containers / volumes
    for m in re.finditer(
        r"\b(container|c|hostPath|volume|port|v|p)\.((?:\??[A-Za-z_][A-Za-z0-9_]*)+)", expr
    ):
        var, tail = m.group(1), m.group(2).replace("?.", ".").replace("?", "")
        if var in ("container", "c"):
            container_fields.add(tail)
            paths.add("spec.containers[]." + tail)
        elif var == "hostPath":
            container_fields.add("hostPath." + tail)
        elif var == "volume":
            container_fields.add("volume." + tail)
        elif var == "port":
            container_fields.add("ports[]." + tail)
    return paths, container_fields


def _collect_strings(obj: Any, out: set[str]) -> None:
    if isinstance(obj, dict):
        for v in obj.values():
            _collect_strings(v, out)
    elif isinstance(obj, list):
        for v in obj:
            _collect_strings(v, out)
    elif isinstance(obj, str):
        out.add(obj)
    elif isinstance(obj, (int, float, bool)):
        out.add(str(obj).lower() if isinstance(obj, bool) else str(obj))


def _literal_strings(expr: str) -> set[str]:
    out = set()
    for m in re.finditer(r"'([^']*)'|\"([^\"]*)\"", expr):
        val = m.group(1) if m.group(1) is not None else m.group(2)
        if val and len(val) <= 120:
            out.add(val)
    return out


def kinds_from_legacy(legacy: dict) -> set[str]:
    kinds: set[str] = set()
    spec = legacy.get("spec") or {}
    for rule in spec.get("rules") or []:
        match = rule.get("match") or {}
        blocks = []
        if isinstance(match.get("any"), list):
            blocks += match["any"]
        if isinstance(match.get("all"), list):
            blocks += match["all"]
        for block in blocks:
            if not isinstance(block, dict):
                continue
            for k in (block.get("resources") or {}).get("kinds") or []:
                kind = str(k).split("/")[-1]
                if kind and "*" not in kind and kind != "Namespace":
                    kinds.add(kind)
                elif kind == "Namespace":
                    kinds.add(kind)
    autogen = ((legacy.get("metadata") or {}).get("annotations") or {}).get(
        "pod-policies.kyverno.io/autogen-controllers"
    )
    if "Pod" in kinds:
        if autogen and str(autogen).strip().lower() == "none":
            pass
        elif autogen:
            for k in str(autogen).split(","):
                k = k.strip()
                if k:
                    kinds.add(k)
        else:
            kinds.update(WORKLOAD_KINDS)
    return kinds


def kinds_from_vpol(vpol: dict) -> set[str]:
    kinds: set[str] = set()
    mc = (vpol.get("spec") or {}).get("matchConstraints") or {}
    for rule in mc.get("resourceRules") or []:
        for res in rule.get("resources") or []:
            base = str(res).split("/")[0].lower()
            if base in KIND_BY_RESOURCE:
                kinds.add(KIND_BY_RESOURCE[base])
            elif base and "*" not in base:
                kinds.add("".join(part.capitalize() for part in base.split("_")) or base)
    return kinds


@dataclass
class PolicyFeatures:
    kinds: set[str] = field(default_factory=set)
    paths: set[str] = field(default_factory=set)
    container_fields: set[str] = field(default_factory=set)
    bare_fields: set[str] = field(default_factory=set)
    literals: set[str] = field(default_factory=set)
    flags: dict[str, bool] = field(default_factory=dict)
    has_variables: bool = False
    has_cluster_context: bool = False

    def as_dict(self) -> dict:
        return {
            "kinds": sorted(self.kinds),
            "paths": sorted(self.paths),
            "container_fields": sorted(self.container_fields),
            "bare_fields": sorted(self.bare_fields),
            "literals": sorted(self.literals)[:100],
            "flags": self.flags,
        }


def extract_features(legacy: dict, vpol: dict) -> PolicyFeatures:
    f = PolicyFeatures()
    f.kinds = kinds_from_legacy(legacy) | kinds_from_vpol(vpol)

    lspec = legacy.get("spec") or {}
    vtexts: set[str] = set()
    for rule in lspec.get("rules") or []:
        validate = rule.get("validate") or {}
        for pat_key in ("pattern", "anyPattern", "pattern"):
            if pat_key in validate:
                _walk_pattern(validate[pat_key], [], f.paths, f.literals)
        for fe in validate.get("foreach") or []:
            if isinstance(fe, dict):
                lst = fe.get("list")
                if isinstance(lst, str):
                    f.paths |= _extract_jmespaths(lst)
                if "pattern" in fe:
                    _walk_pattern(fe["pattern"], [], f.paths, f.literals)
                if "deny" in fe:
                    _collect_strings(fe["deny"], vtexts)
        if "deny" in validate:
            _collect_strings(validate["deny"], vtexts)
        for cond_key in ("preconditions",):
            if cond_key in rule:
                _collect_strings(rule[cond_key], vtexts)
        # condition keys / values
        for txt in vtexts:
            if "request.object." in txt:
                f.paths |= _extract_jmespaths(txt)
        # bare field names in JMESPath conditions (e.g. key: livenessProbe)
        for cond in _iter_conditions(rule):
            key = cond.get("key")
            if isinstance(key, str):
                if "request.object." in key:
                    f.paths |= _extract_jmespaths(key)
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key.strip()):
                    f.bare_fields.add(key.strip())
            val = cond.get("value")
            if isinstance(val, (str, int, float, bool)):
                f.literals.add(str(val))

    vspec = vpol.get("spec") or {}
    vexprs: list[str] = []
    if vspec.get("variables"):
        f.has_variables = True
        for var in vspec["variables"]:
            if isinstance(var, dict) and isinstance(var.get("expression"), str):
                vexprs.append(var["expression"])
    for val in vspec.get("validations") or []:
        if isinstance(val, dict) and isinstance(val.get("expression"), str):
            vexprs.append(val["expression"])
    for mc in vspec.get("matchConditions") or []:
        if isinstance(mc, dict) and isinstance(mc.get("expression"), str):
            vexprs.append(mc["expression"])
    for expr in vexprs:
        paths, cf = _extract_cel_paths(expr)
        f.paths |= paths
        f.container_fields |= cf
        f.literals |= _literal_strings(expr)
        if "resource.Get" in expr or "resource.List" in expr:
            f.has_cluster_context = True
    if "namespaceObject" in json.dumps(vspec):
        f.paths.add("namespaceObject.metadata.name")
        f.has_cluster_context = True

    text = " ".join(sorted(f.paths | f.container_fields | f.bare_fields | f.literals)).lower()
    flags = {
        "apparmor_annotation": "apparmor" in text,
        "apparmor_profile": "apparmorprofile" in text,
        "hostpath": "hostpath" in text,
        "volume_mounts": "volumemounts" in text,
        "volumes": any("volumes" in p.lower() for p in f.paths | f.container_fields),
        "seccomp": "seccomp" in text,
        "rootfs": "readonlyrootfilesystem" in text,
        "probes": any("probe" in x.lower() for x in f.bare_fields | f.container_fields | f.paths),
        "namespace": "namespace" in text,
        "labels": "labels" in text,
        "annotations": "annotations" in text,
        "priority": "priority" in text,
        "replicas": "replicas" in text,
        "image": "image" in text,
        "host_namespaces": any(
            x in text for x in ("hostnetwork", "hostpid", "hostipc", "hostnamespaces")
        ),
        "host_ports": "hostport" in text,
        "service": "Service" in f.kinds,
        "ingress": "Ingress" in f.kinds,
    }
    f.flags = flags
    return f


def _iter_conditions(rule: dict):
    def walk(node):
        if isinstance(node, dict):
            if "key" in node and "operator" in node:
                yield node
            for v in node.values():
                yield from walk(v)
        elif isinstance(node, list):
            for v in node:
                yield from walk(v)

    yield from walk(rule.get("preconditions"))
    yield from walk((rule.get("validate") or {}).get("deny"))
    for fe in (rule.get("validate") or {}).get("foreach") or []:
        if isinstance(fe, dict):
            yield from walk(fe.get("deny"))


def wildcard_literals(features: PolicyFeatures) -> list[str]:
    """Turn policy literals such as 'localhost/*' or 'runtime/default | localhost/*'
    into concrete boundary strings (expanding '*' to 'foo')."""
    out: list[str] = []
    for raw in sorted(features.literals):
        s = raw.strip()
        if not s:
            continue
        if s.startswith("!"):
            s = s[1:]
        if s.startswith("?"):
            s = s[1:]
        parts = [p.strip() for p in s.split("|") if p.strip()]
        for part in parts:
            if "*" in part and ":" not in part:
                out.append(part.replace("*", "foo"))
            if part in ("runtime/default", "localhost/*", "unconfined", "default"):
                out.append(part)
    # stable dedupe
    seen = set()
    res = []
    for x in out:
        if x not in seen:
            seen.add(x)
            res.append(x)
    return res


def _good_container(name: str = "app") -> dict:
    return {
        "name": name,
        "image": "nginx:1.25",
        "securityContext": {
            "allowPrivilegeEscalation": False,
            "privileged": False,
            "readOnlyRootFilesystem": True,
            "runAsNonRoot": True,
            "runAsUser": 1000,
            "capabilities": {"drop": ["ALL"]},
            "seccompProfile": {"type": "RuntimeDefault"},
            "appArmorProfile": {"type": "RuntimeDefault"},
        },
        "resources": {
            "requests": {"cpu": "100m", "memory": "128Mi"},
            "limits": {"cpu": "200m", "memory": "256Mi"},
        },
        "ports": [{"containerPort": 8080, "name": "http"}],
        "livenessProbe": {"httpGet": {"path": "/live", "port": 8080}},
        "readinessProbe": {"httpGet": {"path": "/ready", "port": 8080}},
    }


def _minimal_container(name: str = "app", image: str = "nginx:1.25") -> dict:
    return {"name": name, "image": image}


def _pod_doc(name: str, containers: list[dict], **spec_extra: Any) -> dict:
    spec: dict[str, Any] = {"containers": containers}
    spec.update(spec_extra)
    return {"apiVersion": "v1", "kind": "Pod", "metadata": {"name": name}, "spec": spec}


def _workload_doc(
    kind: str, name: str, containers: list[dict], pod_extra: dict | None = None
) -> dict:
    pod_spec: dict[str, Any] = {"containers": containers}
    if pod_extra:
        pod_spec.update(pod_extra)
    if kind == "Pod":
        return _pod_doc(name, containers, **{k: v for k, v in (pod_extra or {}).items()})
    group, version = CRD_GROUP_BY_KIND.get(kind, ("apps", "v1"))
    if kind == "Job":
        group, version = "batch", "v1"
    elif kind == "CronJob":
        group, version = "batch", "v1"
    elif kind == "ReplicationController":
        group, version = "", "v1"
    elif kind == "Service":
        group, version = "", "v1"
    elif kind == "Ingress":
        group, version = "networking.k8s.io", "v1"
    elif kind == "Namespace":
        group, version = "", "v1"
    elif kind == "Application":
        group, version = "argoproj.io", "v1alpha1"
    api_version = f"{group}/{version}" if group else version
    metadata = {"name": name}
    if kind == "Deployment":
        spec = {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "x"}},
            "template": {"metadata": {"labels": {"app": "x"}}, "spec": pod_spec},
        }
    elif kind == "DaemonSet":
        spec = {
            "selector": {"matchLabels": {"app": "x"}},
            "template": {"metadata": {"labels": {"app": "x"}}, "spec": pod_spec},
        }
    elif kind == "StatefulSet":
        spec = {
            "serviceName": "app",
            "replicas": 1,
            "selector": {"matchLabels": {"app": "x"}},
            "template": {"metadata": {"labels": {"app": "x"}}, "spec": pod_spec},
        }
    elif kind == "ReplicaSet":
        spec = {
            "replicas": 1,
            "selector": {"matchLabels": {"app": "x"}},
            "template": {"metadata": {"labels": {"app": "x"}}, "spec": pod_spec},
        }
    elif kind == "ReplicationController":
        spec = {
            "replicas": 1,
            "selector": {"app": "x"},
            "template": {"metadata": {"labels": {"app": "x"}}, "spec": pod_spec},
        }
    elif kind == "Job":
        spec = {"template": {"metadata": {}, "spec": pod_spec}}
    elif kind == "CronJob":
        spec = {
            "schedule": "*/5 * * * *",
            "jobTemplate": {"spec": {"template": {"metadata": {}, "spec": pod_spec}}},
        }
    elif kind == "Service":
        spec = {
            "type": "ClusterIP",
            "selector": {"app": "x"},
            "ports": [{"port": 80, "targetPort": 8080}],
        }
    elif kind == "Ingress":
        spec = {
            "rules": [
                {
                    "host": "example.com",
                    "http": {
                        "paths": [
                            {
                                "path": "/",
                                "pathType": "Prefix",
                                "backend": {"service": {"name": "app", "port": {"number": 80}}},
                            }
                        ]
                    },
                }
            ]
        }
    elif kind == "Namespace":
        spec = {}
    else:
        spec = {}
    doc: dict[str, Any] = {"apiVersion": api_version, "kind": kind, "metadata": metadata}
    if spec:
        doc["spec"] = spec
    return doc


def _pod_spec_path(kind: str) -> str | None:
    if kind == "Pod":
        return "spec"
    if kind in ("Deployment", "DaemonSet", "StatefulSet", "ReplicaSet", "ReplicationController"):
        return "spec.template.spec"
    if kind == "Job":
        return "spec.template.spec"
    if kind == "CronJob":
        return "spec.jobTemplate.spec.template.spec"
    return None


def _set_at_path(doc: dict, path: str, value: Any) -> bool:
    """Set value in doc following simple dot path with no wildcards."""
    toks = path.split(".")
    cur: Any = doc
    for t in toks[:-1]:
        if not isinstance(cur, dict):
            return False
        if t not in cur or not isinstance(cur[t], dict):
            cur[t] = {}
        cur = cur[t]
    if not isinstance(cur, dict):
        return False
    cur[toks[-1]] = copy.deepcopy(value)
    return True


def generate_resources(features: PolicyFeatures) -> list[dict]:
    """Return list of {name, doc, categories, trigger_paths}."""
    generated: dict[str, dict] = {}

    def add(
        base_name: str,
        doc: dict,
        categories: list[str] | tuple[str, ...],
        triggers: list[str] | tuple[str, ...] = (),
    ) -> None:
        # ensure unique resource name
        name = doc["metadata"]["name"]
        if not re.fullmatch(r"[a-z0-9]([-a-z0-9]*[a-z0-9])?", name):
            name = re.sub(r"[^a-z0-9-]", "-", name.lower()).strip("-") or "res"
            name = re.sub(r"-+", "-", name)[:50].rstrip("-")
            doc = copy.deepcopy(doc)
            doc["metadata"]["name"] = name
        cats = set(categories)
        trig = set(triggers)
        if name in generated:
            generated[name]["categories"] = sorted(set(generated[name]["categories"]) | cats)
            generated[name]["trigger_paths"] = sorted(set(generated[name]["trigger_paths"]) | trig)
            return
        generated[name] = {
            "name": name,
            "doc": doc,
            "categories": sorted(cats),
            "trigger_paths": sorted(trig),
        }

    all_paths = sorted(features.paths)

    def paths_matching(*needles: str) -> list[str]:
        out = []
        for p in all_paths:
            pl = p.lower()
            if any(n in pl for n in needles):
                out.append(p)
        return out

    pod_workload = any(k in ("Pod", *WORKLOAD_KINDS) for k in features.kinds)
    if not features.kinds:
        return []
    # Build a representative Pod suite for Pod/controller policies.
    if pod_workload:
        good = _good_container()
        add(
            "good",
            _pod_doc(
                "good",
                [good],
                securityContext={
                    "runAsNonRoot": True,
                    "seccompProfile": {"type": "RuntimeDefault"},
                    "appArmorProfile": {"type": "RuntimeDefault"},
                },
            ),
            ["baseline"],
            [],
        )
        add("minimal", _pod_doc("minimal", [_minimal_container()]), ["missing_fields"], all_paths)

        no_probes = copy.deepcopy(good)
        no_probes.pop("livenessProbe", None)
        no_probes.pop("readinessProbe", None)
        add(
            "no-probes",
            _pod_doc("no-probes", [no_probes]),
            ["missing_fields"],
            paths_matching("probe"),
        )
        no_res = copy.deepcopy(good)
        no_res.pop("resources", None)
        add(
            "no-resources",
            _pod_doc("no-resources", [no_res]),
            ["missing_fields"],
            paths_matching("resources", "requests", "limits"),
        )
        no_meta = _pod_doc("no-metadata", [copy.deepcopy(good)])
        add(
            "no-metadata",
            no_meta,
            ["missing_fields"],
            paths_matching("labels", "annotations", "metadata"),
        )
        no_sc = copy.deepcopy(good)
        no_sc.pop("securityContext", None)
        add(
            "no-security-context",
            _pod_doc("no-security-context", [no_sc]),
            ["missing_fields"],
            paths_matching("securitycontext"),
        )

        priv = copy.deepcopy(good)
        priv["securityContext"]["privileged"] = True
        add(
            "privileged",
            _pod_doc("privileged", [priv]),
            ["boundary_values"],
            paths_matching("privileged"),
        )
        ape = copy.deepcopy(good)
        ape["securityContext"]["allowPrivilegeEscalation"] = True
        add(
            "allow-privilege-escalation",
            _pod_doc("allow-privilege-escalation", [ape]),
            ["boundary_values"],
            paths_matching("allowprivilegeescalation", "privilegeescalation"),
        )
        rw = copy.deepcopy(good)
        rw["securityContext"]["readOnlyRootFilesystem"] = False
        add(
            "readonly-rootfs-false",
            _pod_doc("readonly-rootfs-false", [rw]),
            ["boundary_values", "missing_fields"],
            paths_matching("readonlyrootfilesystem", "rootfs"),
        )
        root = copy.deepcopy(good)
        root["securityContext"]["runAsNonRoot"] = False
        root["securityContext"]["runAsUser"] = 0
        add(
            "run-as-root",
            _pod_doc("run-as-root", [root]),
            ["boundary_values"],
            paths_matching("runasnonroot", "runasuser", "runas"),
        )
        cap = copy.deepcopy(good)
        cap["securityContext"]["capabilities"] = {"add": ["NET_ADMIN"], "drop": []}
        add(
            "capabilities-add",
            _pod_doc("capabilities-add", [cap]),
            ["boundary_values"],
            paths_matching("capabilities", "capabilit"),
        )
        nocap = copy.deepcopy(good)
        nocap["securityContext"]["capabilities"] = {"add": ["SYS_ADMIN"]}
        add(
            "capabilities-no-drop-all",
            _pod_doc("capabilities-no-drop-all", [nocap]),
            ["boundary_values"],
            paths_matching("capabilities", "drop"),
        )
        proc = copy.deepcopy(good)
        proc["securityContext"]["procMount"] = "Unmasked"
        add(
            "proc-mount-unmasked",
            _pod_doc("proc-mount-unmasked", [proc]),
            ["boundary_values"],
            paths_matching("procmount"),
        )

        for slug, image in (
            ("latest", "nginx:latest"),
            ("no-tag", "nginx"),
            ("untrusted-registry", "docker.io/library/nginx:1.25"),
        ):
            c = copy.deepcopy(good)
            c["image"] = image
            add(
                f"image-{slug}",
                _pod_doc(f"image-{slug}", [c]),
                ["boundary_values"],
                paths_matching("image"),
            )

        for flag, slug in (
            ("hostNetwork", "host-network"),
            ("hostPID", "host-pid"),
            ("hostIPC", "host-ipc"),
        ):
            add(
                f"host-{slug.split('-')[-1]}",
                _pod_doc(f"pod-{slug}", [copy.deepcopy(good)], **{flag: True}),
                ["boundary_values"],
                paths_matching(flag.lower(), "hostnamespaces"),
            )
        hp = copy.deepcopy(good)
        hp["ports"] = [{"containerPort": 8080, "hostPort": 80}]
        add(
            "host-port-80",
            _pod_doc("host-port-80", [hp]),
            ["boundary_values"],
            paths_matching("hostport"),
        )
        hp0 = copy.deepcopy(good)
        hp0["ports"] = [{"containerPort": 8080, "hostPort": 0}]
        add(
            "host-port-zero",
            _pod_doc("host-port-zero", [hp0]),
            ["boundary_values"],
            paths_matching("hostport"),
        )
        add(
            "sysctls-unsafe",
            _pod_doc(
                "sysctls-unsafe",
                [copy.deepcopy(good)],
                securityContext={
                    "sysctls": [{"name": "net.ipv4.ip_forward", "value": "1"}],
                    "seccompProfile": {"type": "RuntimeDefault"},
                },
            ),
            ["boundary_values"],
            paths_matching("sysctls"),
        )
        sec = copy.deepcopy(good)
        sec["securityContext"]["seccompProfile"] = {"type": "Unconfined"}
        add(
            "container-seccomp-unconfined",
            _pod_doc("container-seccomp-unconfined", [sec]),
            ["boundary_values"],
            paths_matching("seccomp"),
        )
        add(
            "pod-seccomp-unconfined",
            _pod_doc(
                "pod-seccomp-unconfined",
                [copy.deepcopy(good)],
                securityContext={"seccompProfile": {"type": "Unconfined"}},
            ),
            ["boundary_values"],
            paths_matching("seccomp"),
        )

        # init containers (requirement: init containers)
        init_priv = {
            "name": "init",
            "image": "busybox:1.36",
            "securityContext": {"privileged": True},
        }
        add(
            "init-privileged",
            _pod_doc("init-privileged", [copy.deepcopy(good)], initContainers=[init_priv]),
            ["init_containers", "boundary_values"],
            paths_matching("initcontainers", "privileged"),
        )
        init_latest = {"name": "init", "image": "busybox:latest"}
        add(
            "init-latest",
            _pod_doc(
                "init-latest", [copy.deepcopy(good)], initContainers=[copy.deepcopy(init_latest)]
            ),
            ["init_containers", "boundary_values"],
            paths_matching("initcontainers", "image"),
        )
        init_no_sc = {"name": "init", "image": "busybox:1.36"}
        add(
            "init-missing-securitycontext",
            _pod_doc(
                "init-missing-securitycontext",
                [copy.deepcopy(good)],
                initContainers=[copy.deepcopy(init_no_sc)],
            ),
            ["init_containers", "missing_fields"],
            paths_matching("initcontainers", "securitycontext", "readonlyrootfilesystem"),
        )
        eph_latest = {"name": "debug", "image": "busybox:latest"}
        add(
            "ephemeral-latest",
            _pod_doc("ephemeral-latest", [copy.deepcopy(good)], ephemeralContainers=[eph_latest]),
            ["container_variants", "boundary_values"],
            paths_matching("ephemeralcontainers", "image"),
        )
        eph_priv = {
            "name": "debug",
            "image": "busybox:1.36",
            "securityContext": {"privileged": True},
        }
        add(
            "ephemeral-privileged",
            _pod_doc("ephemeral-privileged", [copy.deepcopy(good)], ephemeralContainers=[eph_priv]),
            ["container_variants", "boundary_values"],
            paths_matching("ephemeralcontainers", "privileged"),
        )

        # AppArmor annotations and profiles, driven by extracted paths/literals.
        if features.flags.get("apparmor_annotation"):
            wl = wildcard_literals(features)
            ann_values: list[tuple[str, str]] = []
            for val in wl + ["localhost/foo", "runtime/default", "unconfined", ""]:
                if val.startswith("!"):
                    continue
                if (val, val) not in ann_values:
                    ann_values.append((val, val))
            for _i, (_slug_src, val) in enumerate(ann_values[:5]):
                slug = re.sub(r"[^a-z0-9]+", "-", (val or "empty").lower()).strip("-") or "empty"
                doc = _pod_doc(f"apparmor-annotation-{slug}", [copy.deepcopy(good)])
                doc["metadata"]["annotations"] = {
                    "container.apparmor.security.beta.kubernetes.io/app": val
                }
                add(
                    f"apparmor-annotation-{slug}",
                    doc,
                    ["boundary_values"],
                    paths_matching("apparmor", "annotations"),
                )
        if features.flags.get("apparmor_profile"):
            for where, slug in (("pod", "pod"), ("container", "container")):
                for val in ("Unconfined", "RuntimeDefault", "Localhost"):
                    doc = _pod_doc(
                        f"apparmor-profile-{slug}-{val.lower()}",
                        [copy.deepcopy(good)],
                    )
                    if where == "pod":
                        doc["spec"].setdefault("securityContext", {})["appArmorProfile"] = {
                            "type": val
                        }
                    else:
                        doc["spec"]["containers"][0].setdefault("securityContext", {})[
                            "appArmorProfile"
                        ] = {"type": val}
                    add(
                        f"apparmor-profile-{slug}-{val.lower()}",
                        doc,
                        ["boundary_values"],
                        paths_matching("apparmorprofile"),
                    )
        if features.flags.get("hostpath") or features.flags.get("volume_mounts"):
            # hostPath volume with no volumeMounts: surfaces missing-field CEL errors
            add(
                "hostpath-volume-unmounted",
                _pod_doc(
                    "hostpath-volume-unmounted",
                    [copy.deepcopy(good)],
                    volumes=[{"name": "hostpath", "hostPath": {"path": "/tmp"}}],
                ),
                ["missing_fields", "boundary_values"],
                paths_matching("volumes", "hostpath", "volumemounts"),
            )
            rw_mount = copy.deepcopy(good)
            rw_mount["volumeMounts"] = [
                {"name": "hostpath", "mountPath": "/mnt", "readOnly": False}
            ]
            add(
                "hostpath-volume-mounted-rw",
                _pod_doc(
                    "hostpath-volume-mounted-rw",
                    [rw_mount],
                    volumes=[{"name": "hostpath", "hostPath": {"path": "/tmp"}}],
                ),
                ["boundary_values"],
                paths_matching("volumes", "hostpath", "volumemounts"),
            )
            ro_mount = copy.deepcopy(good)
            ro_mount["volumeMounts"] = [{"name": "hostpath", "mountPath": "/mnt", "readOnly": True}]
            add(
                "hostpath-volume-mounted-ro",
                _pod_doc(
                    "hostpath-volume-mounted-ro",
                    [ro_mount],
                    volumes=[{"name": "hostpath", "hostPath": {"path": "/tmp"}}],
                ),
                ["boundary_values"],
                paths_matching("volumes", "hostpath", "volumemounts"),
            )
            add(
                "hostpath-docker-sock",
                _pod_doc(
                    "hostpath-docker-sock",
                    [copy.deepcopy(good)],
                    volumes=[
                        {
                            "name": "docker",
                            "hostPath": {"path": "/var/run/docker.sock", "type": "Socket"},
                        }
                    ],
                ),
                ["boundary_values"],
                paths_matching("volumes", "hostpath"),
            )
        if features.flags.get("namespace"):
            for ns in ("default", "prod"):
                doc = _pod_doc(f"namespace-{ns}", [copy.deepcopy(good)])
                doc["metadata"]["namespace"] = ns
                add(
                    f"namespace-{ns}",
                    doc,
                    ["boundary_values"],
                    paths_matching("namespace", "metadata"),
                )
        if features.flags.get("priority"):
            for val, slug in (
                ("system-cluster-critical", "system-cluster-critical"),
                ("high-priority", "high-priority"),
                ("", "empty"),
            ):
                add(
                    f"priority-{slug}",
                    _pod_doc(f"priority-{slug}", [copy.deepcopy(good)], priorityClassName=val),
                    ["boundary_values"],
                    paths_matching("priority"),
                )
        if features.flags.get("labels"):
            doc = _pod_doc("labels-present", [copy.deepcopy(good)])
            doc["metadata"]["labels"] = {"app": "x", "team": "platform"}
            add("labels-present", doc, ["boundary_values"], paths_matching("labels"))
        if features.flags.get("annotations"):
            doc = _pod_doc("annotations-present", [copy.deepcopy(good)])
            doc["metadata"]["annotations"] = {"owner": "team"}
            add("annotations-present", doc, ["boundary_values"], paths_matching("annotations"))

        # Workload kinds from match blocks (and legacy autogen expansion).
        kinds = sorted(k for k in features.kinds if k != "Pod")
        for kind in kinds:
            if kind in ("Service", "Ingress", "Namespace", "ConfigMap", "Secret", "Node"):
                continue
            if kind not in ("Deployment", *WORKLOAD_KINDS, "Application", "AppProject"):
                continue
            for slug, container in (
                ("missing-probes", {"name": "app", "image": "nginx:1.25"}),
                (
                    "privileged-latest",
                    {
                        "name": "app",
                        "image": "nginx:latest",
                        "securityContext": {"privileged": True},
                    },
                ),
            ):
                doc = _workload_doc(kind, f"workload-{kind.lower()}-{slug}", [container])
                add(
                    f"workload-{kind.lower()}-{slug}",
                    doc,
                    [
                        "workload_kinds",
                        "missing_fields" if slug == "missing-probes" else "boundary_values",
                    ],
                    paths_matching(kind.lower(), "probes", "image", "privileged"),
                )

    # Service / Ingress / other matched kinds (even if no Pod workload)
    if "Service" in features.kinds:
        add(
            "service-clusterip",
            _workload_doc("Service", "service-clusterip", []),
            ["boundary_values"],
            paths_matching("service", "ports", "type"),
        )
        lb = _workload_doc("Service", "service-loadbalancer", [])
        lb["spec"]["type"] = "LoadBalancer"
        lb["spec"]["externalIPs"] = ["203.0.113.10"]
        lb["spec"]["externalTrafficPolicy"] = "Local"
        add(
            "service-loadbalancer-external-ips",
            lb,
            ["boundary_values"],
            paths_matching("service", "externalips", "loadbalancer", "type"),
        )
        np = _workload_doc("Service", "service-nodeport", [])
        np["spec"]["type"] = "NodePort"
        np["spec"]["ports"] = [{"port": 80, "nodePort": 30080}]
        add("service-nodeport", np, ["boundary_values"], paths_matching("nodeport", "ports"))
        add(
            "service-missing-fields",
            {
                "apiVersion": "v1",
                "kind": "Service",
                "metadata": {"name": "service-missing-fields"},
                "spec": {},
            },
            ["missing_fields"],
            all_paths,
        )
    if "Ingress" in features.kinds:
        add(
            "ingress-no-tls",
            _workload_doc("Ingress", "ingress-no-tls", []),
            ["boundary_values"],
            paths_matching("ingress", "tls", "host"),
        )
        tls = _workload_doc("Ingress", "ingress-with-tls", [])
        tls["spec"]["tls"] = [{"hosts": ["example.com"], "secretName": "tls-secret"}]
        add("ingress-with-tls", tls, ["boundary_values"], paths_matching("tls"))
        empty_host = _workload_doc("Ingress", "ingress-empty-host", [])
        empty_host["spec"]["rules"][0]["host"] = ""
        add("ingress-empty-host", empty_host, ["boundary_values"], paths_matching("host"))
        add(
            "ingress-missing-fields",
            {
                "apiVersion": "networking.k8s.io/v1",
                "kind": "Ingress",
                "metadata": {"name": "ingress-missing-fields"},
                "spec": {},
            },
            ["missing_fields"],
            all_paths,
        )
    if "Namespace" in features.kinds and not pod_workload:
        add(
            "namespace-good",
            {
                "apiVersion": "v1",
                "kind": "Namespace",
                "metadata": {"name": "namespace-good", "labels": {"app": "x"}},
            },
            ["baseline"],
            [],
        )
        add(
            "namespace-minimal",
            {"apiVersion": "v1", "kind": "Namespace", "metadata": {"name": "namespace-minimal"}},
            ["missing_fields"],
            all_paths,
        )

    # For non-Pod-only pairs, still create kind minimal resources.
    if not pod_workload:
        for kind in sorted(features.kinds):
            if kind in ("Service", "Ingress", "Namespace"):
                continue
            doc = _workload_doc(kind, f"kind-{kind.lower()}-minimal", [_minimal_container()])
            add(f"kind-{kind.lower()}-minimal", doc, ["missing_fields"], all_paths)
            good_doc = _workload_doc(kind, f"kind-{kind.lower()}-good", [_good_container()])
            add(f"kind-{kind.lower()}-good", good_doc, ["baseline"], [])

    return [generated[k] for k in sorted(generated)]


def resource_to_yaml(doc: dict) -> str:
    return yaml.safe_dump(doc, sort_keys=False, width=100)


def generation_report(features: PolicyFeatures, resources: list[dict]) -> dict:
    cats: dict[str, int] = {}
    pairs: dict[str, int] = {}
    for r in resources:
        for c in r["categories"]:
            cats[c] = cats.get(c, 0) + 1
            pairs[c] = pairs.get(c, 0) + 1
    covered_paths = set()
    for r in resources:
        covered_paths.update(r["trigger_paths"])
    return {
        "kinds": sorted(features.kinds),
        "extracted_paths": sorted(features.paths),
        "extracted_path_count": len(features.paths),
        "container_fields": sorted(features.container_fields),
        "bare_fields": sorted(features.bare_fields),
        "resources_count": len(resources),
        "categories": cats,
        "covered_paths_count": len(covered_paths & features.paths),
    }
