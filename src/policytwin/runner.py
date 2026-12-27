"""Run pinned Kyverno CLIs offline and normalize policy-report outcomes."""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import tempfile
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
LEGACY_CLI = ROOT / ".runtime" / "bin" / "k119" / "kyverno"
CEL_CLI = ROOT / ".runtime" / "bin" / "k120" / "kyverno"
LEGACY_VERSION = "1.19.2"
CEL_VERSION = "1.20.0"

DECISIONS = ("allow", "deny", "error", "tool_error")


def _clean_env() -> dict[str, str]:
    env = dict(os.environ)
    env.setdefault("NO_COLOR", "1")
    env["TERM"] = "dumb"
    return env


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"))


def sha256_text(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()


def parse_version_output(text: str) -> str | None:
    m = re.search(r"^Version:\s*(\S+)", text, re.M)
    return m.group(1) if m else None


def tool_version(cli_path: Path | str) -> dict:
    cli_path = Path(cli_path)
    proc = subprocess.run(
        [str(cli_path), "version"], capture_output=True, text=True, timeout=30, env=_clean_env()
    )
    version = parse_version_output(proc.stdout) or parse_version_output(proc.stderr)
    return {
        "path": str(cli_path),
        "exists": cli_path.exists(),
        "version": version,
        "returncode": proc.returncode,
        "output": proc.stdout.strip(),
    }


def _parse_report(stdout: str) -> dict | None:
    for line in reversed(stdout.splitlines()):
        line = line.strip()
        if line.startswith("{"):
            try:
                obj = json.loads(line)
            except json.JSONDecodeError:
                continue
            if isinstance(obj, dict) and "results" in obj:
                return obj
    return None


def _outcome_from_raw(raw: list[dict]) -> dict:
    statuses = sorted({str(r.get("result", "")) for r in raw if r.get("result")})
    messages = []
    for r in raw:
        msg = str(r.get("message") or "")
        if len(msg) > 400:
            msg = msg[:400] + "..."
        messages.append(msg)
    if any(s == "error" for s in statuses):
        decision = "error"
    elif any(s in ("fail", "warn") for s in statuses):
        decision = "deny"
    else:
        decision = "allow"
    return {
        "decision": decision,
        "statuses": statuses,
        "messages": messages,
        "raw": [
            {
                "result": r.get("result"),
                "rule": r.get("rule"),
                "policy": r.get("policy"),
                "message": str(r.get("message") or "")[:300],
            }
            for r in raw
        ],
    }


def evaluate_batch(
    cli_path: Path | str,
    policy_doc: dict,
    resources: list[dict],
    timeout: int = 90,
    workdir: str | None = None,
) -> dict:
    """Evaluate one policy against a list of resource documents offline.

    Returns {"ok", "batch_error", "results": {resource_name: outcome}}.
    """
    cli_path = Path(cli_path)
    if not cli_path.exists():
        return {
            "ok": False,
            "batch_error": f"CLI not found: {cli_path}",
            "results": {
                r["metadata"]["name"]: {
                    "decision": "tool_error",
                    "statuses": [],
                    "messages": [],
                    "raw": [],
                }
                for r in resources
            },
        }
    with tempfile.TemporaryDirectory(prefix="policytwin-", dir=workdir) as td:
        tpath = Path(td)
        policy_file = tpath / "policy.yaml"
        policy_file.write_text(yaml.safe_dump(policy_doc, sort_keys=False))
        res_dir = tpath / "resources"
        res_dir.mkdir()
        for i, doc in enumerate(resources):
            name = doc["metadata"]["name"]
            safe = re.sub(r"[^a-zA-Z0-9_.-]", "-", name)
            (res_dir / f"{i:03d}-{safe}.yaml").write_text(yaml.safe_dump(doc, sort_keys=False))
        cmd = [
            str(cli_path),
            "apply",
            str(policy_file),
            "--resource",
            str(res_dir),
            "--policy-report",
            "--output-format",
            "json",
            "--continue-on-error",
        ]
        try:
            proc = subprocess.run(
                cmd, capture_output=True, text=True, timeout=timeout, env=_clean_env()
            )
        except subprocess.TimeoutExpired:
            return {
                "ok": False,
                "batch_error": f"timeout after {timeout}s",
                "results": {
                    r["metadata"]["name"]: {
                        "decision": "tool_error",
                        "statuses": [],
                        "messages": [],
                        "raw": [],
                    }
                    for r in resources
                },
            }
        report = _parse_report(proc.stdout)
        if report is None:
            text = (proc.stdout + "\n" + proc.stderr).strip()
            # Empty stdout with rc 0 / 1 means no results? Kyverno emits no
            # JSON when nothing matched; treat that as allow for all resources.
            if proc.returncode == 0 and "Error:" not in text:
                results = {
                    r["metadata"]["name"]: {
                        "decision": "allow",
                        "statuses": [],
                        "messages": [],
                        "raw": [],
                    }
                    for r in resources
                }
                return {
                    "ok": True,
                    "batch_error": None,
                    "results": results,
                    "stderr": proc.stderr[-400:],
                }
            err = text[-800:]
            return {
                "ok": False,
                "batch_error": err,
                "results": {
                    r["metadata"]["name"]: {
                        "decision": "tool_error",
                        "statuses": [],
                        "messages": [],
                        "raw": [],
                    }
                    for r in resources
                },
                "stderr": proc.stderr[-400:],
            }
        per_name: dict[str, list[dict]] = {}
        for item in report.get("results") or []:
            res_list = item.get("resources") or []
            if not res_list:
                continue
            name = res_list[0].get("name")
            if name:
                per_name.setdefault(name, []).append(
                    {
                        "result": item.get("result"),
                        "message": item.get("message"),
                        "policy": item.get("policy"),
                        "rule": item.get("rule"),
                        "source": item.get("source"),
                    }
                )
        results = {}
        for r in resources:
            name = r["metadata"]["name"]
            raw = per_name.get(name, [])
            results[name] = _outcome_from_raw(raw)
        return {
            "ok": True,
            "batch_error": None,
            "results": results,
            "stderr": proc.stderr[-400:],
        }


def evaluate_pair(
    legacy_doc: dict,
    cel_doc: dict,
    resources: list[dict],
    legacy_cli: Path = LEGACY_CLI,
    cel_cli: Path = CEL_CLI,
    timeout: int = 90,
) -> dict:
    legacy = evaluate_batch(legacy_cli, legacy_doc, resources, timeout=timeout)
    cel = evaluate_batch(cel_cli, cel_doc, resources, timeout=timeout)
    differences = []
    for r in resources:
        name = r["metadata"]["name"]
        lo = legacy["results"].get(name)
        co = cel["results"].get(name)
        if lo and co and lo["decision"] != co["decision"]:
            differences.append(
                {
                    "resource": name,
                    "legacy_decision": lo["decision"],
                    "cel_decision": co["decision"],
                    "legacy_statuses": lo["statuses"],
                    "cel_statuses": co["statuses"],
                    "legacy_messages": lo["messages"],
                    "cel_messages": co["messages"],
                }
            )
    return {
        "legacy": {"ok": legacy["ok"], "batch_error": legacy["batch_error"]},
        "cel": {"ok": cel["ok"], "batch_error": cel["batch_error"]},
        "legacy_results": legacy["results"],
        "cel_results": cel["results"],
        "differences": differences,
    }


class OutcomeCache:
    """Memoized single-resource evaluation used by the minimizer."""

    def __init__(self, legacy_doc: dict, cel_doc: dict, timeout: int = 45):
        self.legacy_doc = legacy_doc
        self.cel_doc = cel_doc
        self.timeout = timeout
        self.legacy_sha = sha256_text(canonical_json(legacy_doc))
        self.cel_sha = sha256_text(canonical_json(cel_doc))
        self._cache: dict[tuple[str, str, str], dict] = {}
        self.calls = 0

    def _one(self, role: str, doc: dict, policy_sha: str, resource: dict) -> dict:
        rkey = sha256_text(canonical_json(resource))
        key = (role, policy_sha, rkey)
        if key not in self._cache:
            cli = LEGACY_CLI if role == "legacy" else CEL_CLI
            res = evaluate_batch(cli, doc, [resource], timeout=self.timeout)
            self.calls += 1
            if not res["ok"]:
                outcome = {
                    "decision": "tool_error",
                    "statuses": [],
                    "messages": [res["batch_error"] or ""],
                    "raw": [],
                }
            else:
                outcome = res["results"][resource["metadata"]["name"]]
            self._cache[key] = outcome
        return self._cache[key]

    def outcomes(self, resource: dict) -> tuple[dict, dict]:
        return (
            self._one("legacy", self.legacy_doc, self.legacy_sha, resource),
            self._one("cel", self.cel_doc, self.cel_sha, resource),
        )

    def differs(self, resource: dict) -> bool:
        legacy, cel = self.outcomes(resource)
        return legacy["decision"] != cel["decision"] and "tool_error" not in (
            legacy["decision"],
            cel["decision"],
        )


def run_kyverno_test(cli_path: Path | str, case_dir: Path | str, timeout: int = 60) -> dict:
    cmd = [str(cli_path), "test", str(case_dir)]
    try:
        proc = subprocess.run(
            cmd, capture_output=True, text=True, timeout=timeout, env=_clean_env()
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "returncode": None, "summary": "timeout", "stdout_tail": ""}
    out = proc.stdout + "\n" + proc.stderr
    m = re.search(r"Test Summary:.*", out)
    summary = m.group(0).strip() if m else ""
    return {
        "ok": proc.returncode == 0,
        "returncode": proc.returncode,
        "summary": summary,
        "stdout_tail": out[-1000:],
    }


def run_cli_test_for_policy_forms(
    legacy_dir: Path, cel_dir: Path, legacy_cli: Path = LEGACY_CLI, cel_cli: Path = CEL_CLI
) -> dict:
    return {
        "legacy": run_kyverno_test(legacy_cli, legacy_dir),
        "cel": run_kyverno_test(cel_cli, cel_dir),
    }
