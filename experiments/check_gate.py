#!/usr/bin/env python3
"""Automated gate check for policytwin.

Reads checked-in reports and verifies pinned CLI binaries and exported
`kyverno test` cases live, then writes reports/gate.json. All observed values
are computed from real reports/execution, never hardcoded expected outcomes.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
FOUR_CATEGORIES = ("missing_fields", "boundary_values", "init_containers", "workload_kinds")
REQUIRED_REPORTS = (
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


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _version_tuple(version: str) -> tuple[int, ...]:
    nums = re.findall(r"\d+", version or "")
    return tuple(int(n) for n in nums[:3]) if nums else ()


def _load_json(path: Path) -> dict:
    if not path.exists():
        return {}
    try:
        return json.loads(path.read_text())
    except json.JSONDecodeError:
        return {}


def _tool_version_output(binary: Path) -> str | None:
    if not binary.exists():
        return None
    try:
        proc = subprocess.run([str(binary), "version"], capture_output=True, text=True, timeout=30)
    except (OSError, subprocess.TimeoutExpired):
        return None
    for line in (proc.stdout + "\n" + proc.stderr).splitlines():
        if line.startswith("Version:"):
            return line.split(":", 1)[1].strip().lstrip("v")
    return None


def _live_kyverno_test(binary: Path, case_dir: Path) -> dict:
    if not binary.exists():
        return {"ok": False, "summary": "binary missing"}
    try:
        proc = subprocess.run(
            [str(binary), "test", str(case_dir)],
            capture_output=True,
            text=True,
            timeout=60,
            env={**os.environ, "NO_COLOR": "1", "TERM": "dumb"},
        )
    except subprocess.TimeoutExpired:
        return {"ok": False, "summary": "timeout"}
    out = proc.stdout + "\n" + proc.stderr
    m = re.search(r"Test Summary:.*", out)
    return {
        "ok": proc.returncode == 0,
        "summary": m.group(0).strip() if m else "",
        "returncode": proc.returncode,
    }


def collect_evidence(root: Path, live: bool = True) -> dict:
    reports = root / "reports"
    reports_data = {
        name: _load_json(reports / name) for name in REQUIRED_REPORTS if name.endswith(".json")
    }
    report_files_present = {
        name: (reports / name).exists() and (reports / name).stat().st_size > 0
        for name in REQUIRED_REPORTS
    }
    tool_versions = reports_data.get("tool_versions.json", {})
    evaluation = reports_data.get("evaluation.json", {})
    diffs = reports_data.get("diffs.json", {})

    legacy_bin = root / ".runtime/bin/k119/kyverno"
    cel_bin = root / ".runtime/bin/k120/kyverno"

    live_tools = {}
    for role, binary in (("legacy", legacy_bin), ("cel", cel_bin)):
        rec = (tool_versions.get("tools") or {}).get(role, {})
        actual_version = _tool_version_output(binary) if live else None
        actual_sha = _sha256(binary) if binary.exists() else None
        recorded_sha = rec.get("binary_sha256")
        live_tools[role] = {
            "binary_exists": binary.exists(),
            "actual_version": actual_version,
            "recorded_version": rec.get("version"),
            "actual_binary_sha256": actual_sha,
            "recorded_binary_sha256": recorded_sha,
            "sha_matches_record": bool(actual_sha and recorded_sha and actual_sha == recorded_sha),
            "archive_sha256": rec.get("archive_sha256"),
            "archive_sha256_verified": rec.get("archive_sha256_verified"),
            "version_matches_record": bool(
                actual_version and rec.get("version") and actual_version == rec.get("version")
            ),
        }

    # Live kyverno test check of every exported case.
    case_checks = []
    diffs_list = diffs.get("diffs") or []
    cases_root = root / "cases"
    for d in diffs_list:
        case_rel = d.get("case_dir", "")
        case_dir = root / case_rel if case_rel else cases_root / d.get("id", "")
        entry = {
            "id": d.get("id"),
            "case_dir": case_rel,
            "resource_exists": (case_dir / "resource.yaml").exists(),
            "legacy_files_exist": (
                (case_dir / "legacy/policy.yaml").exists()
                and (case_dir / "legacy/kyverno-test.yaml").exists()
            ),
            "cel_files_exist": (
                (case_dir / "cel/policy.yaml").exists()
                and (case_dir / "cel/kyverno-test.yaml").exists()
            ),
            "legacy_live": {"ok": False},
            "cel_live": {"ok": False},
        }
        if live:
            entry["legacy_live"] = _live_kyverno_test(legacy_bin, case_dir / "legacy")
            entry["cel_live"] = _live_kyverno_test(cel_bin, case_dir / "cel")
        case_checks.append(entry)

    cli_help_ok = False
    cli_help_error = ""
    if live:
        env = dict(os.environ)
        env["PYTHONPATH"] = str(root / "src")
        try:
            proc = subprocess.run(
                [sys.executable, "-m", "policytwin.cli", "--help"],
                capture_output=True,
                text=True,
                timeout=30,
                env=env,
            )
            cli_help_ok = proc.returncode == 0 and "usage:" in proc.stdout.lower()
            if not cli_help_ok:
                cli_help_error = (proc.stdout + proc.stderr)[-300:]
        except (OSError, subprocess.TimeoutExpired) as exc:
            cli_help_error = str(exc)

    test_count = 0
    tests_dir = root / "tests"
    if tests_dir.exists():
        for p in sorted(tests_dir.glob("test_*.py")):
            test_count += len(re.findall(r"^\s*def test_", p.read_text(), re.M))

    eval_pairs = evaluation.get("pairs") or []
    legacy_ok_pairs = sum(1 for p in eval_pairs if p.get("legacy_ok"))
    cel_ok_pairs = sum(1 for p in eval_pairs if p.get("cel_ok"))
    both_ok_pairs = sum(1 for p in eval_pairs if p.get("legacy_ok") and p.get("cel_ok"))

    return {
        "root": str(root),
        "reports": reports_data,
        "report_files_present": report_files_present,
        "tools_live": live_tools,
        "case_checks": case_checks,
        "cli_help_ok": cli_help_ok,
        "cli_help_error": cli_help_error,
        "test_count": test_count,
        "eval_counts": {
            "legacy_ok_pairs": legacy_ok_pairs,
            "cel_ok_pairs": cel_ok_pairs,
            "both_ok_pairs": both_ok_pairs,
            "pairs_total": len(eval_pairs),
        },
    }


def _probe_ok(probe: dict) -> bool:
    if not probe.get("reproduced"):
        return False
    if probe.get("repetitions_per_cli") != 2:
        return False
    lruns = (probe.get("legacy") or {}).get("runs") or []
    cruns = (probe.get("cel") or {}).get("runs") or []
    if len(lruns) != 2 or len(cruns) != 2:
        return False
    ld = {r.get("decision") for r in lruns}
    cd = {r.get("decision") for r in cruns}
    if len(ld) != 1 or len(cd) != 1:
        return False
    if ld == cd or "tool_error" in (ld | cd):
        return False
    return bool(probe.get("repetitions_consistent"))


def compute_gate(ev: dict) -> dict:
    reports = ev["reports"]
    coverage = reports.get("coverage.json", {})
    evaluation = reports.get("evaluation.json", {})
    cited = reports.get("cited_findings.json", {})
    diffs_report = reports.get("diffs.json", {})
    prior = reports.get("prior_art_check.json", {})
    tools = ev["tools_live"]
    eval_counts = ev["eval_counts"]

    # --- S1
    legacy_version = tools["legacy"]["actual_version"] or ""
    cel_version = tools["cel"]["actual_version"] or ""
    legacy_version_ok = legacy_version.startswith("1.19.")
    cel_version_ok = _version_tuple(cel_version) >= (1, 20, 0)
    s1_passed = bool(
        tools["legacy"]["binary_exists"]
        and tools["cel"]["binary_exists"]
        and legacy_version_ok
        and cel_version_ok
        and tools["legacy"]["sha_matches_record"]
        and tools["cel"]["sha_matches_record"]
        and tools["legacy"]["version_matches_record"]
        and tools["cel"]["version_matches_record"]
        and coverage.get("total_resources", 0) > 0
        and eval_counts["both_ok_pairs"] > 0
    )
    s1 = {
        "id": "S1",
        "description": (
            "Pins real Kyverno 1.19 legacy CLI and a real 1.20+ CEL-capable CLI "
            "(release binaries under ignored .runtime, versions recorded) and evaluates "
            "validation rules locally offline."
        ),
        "threshold": (
            "legacy version 1.19.x and CEL version >=1.20.x; actual binary sha256 and "
            "version match recorded pins; offline evaluations recorded (>0 pairs, >0 resources)"
        ),
        "observed": {
            "legacy_version": legacy_version,
            "cel_version": cel_version,
            "legacy_sha_matches_record": tools["legacy"]["sha_matches_record"],
            "cel_sha_matches_record": tools["cel"]["sha_matches_record"],
            "legacy_version_matches_record": tools["legacy"]["version_matches_record"],
            "cel_version_matches_record": tools["cel"]["version_matches_record"],
            "archive_sha256_verified": {
                "legacy": tools["legacy"]["archive_sha256_verified"],
                "cel": tools["cel"]["archive_sha256_verified"],
            },
            "offline_pairs_both_ok": eval_counts["both_ok_pairs"],
            "offline_resources_generated": coverage.get("total_resources", 0),
        },
        "passed": s1_passed,
    }

    # --- S2
    pairs_both = coverage.get("pairs_both_forms_ok", 0)
    pairs_cat = coverage.get("pairs_with_category", {})
    pairs_all_four = coverage.get("pairs_with_all_four_categories", 0)
    pairs_extracted = sum(
        1 for p in coverage.get("pairs", []) if p.get("extracted_path_count", 0) > 0
    )
    s2_passed = bool(
        pairs_both >= 40
        and all(pairs_cat.get(c, 0) >= 40 for c in FOUR_CATEGORIES)
        and pairs_all_four >= 40
        and pairs_extracted >= 40
        and coverage.get("pairs_with_resources", 0) >= 40
    )
    s2 = {
        "id": "S2",
        "description": (
            "Generates boundary resources from policy match blocks/field paths "
            "(missing fields, boundary values, init containers, workload kinds) for >=40 "
            "public/corpus policy pairs; evaluates both legacy and CEL forms."
        ),
        "threshold": (
            ">=40 pairs evaluated with both forms OK; >=40 pairs include each of "
            "missing_fields, boundary_values, init_containers, workload_kinds "
            "(and >=40 pairs with all four categories)"
        ),
        "observed": {
            "pairs_both_forms_ok": pairs_both,
            "pairs_with_resources": coverage.get("pairs_with_resources", 0),
            "pairs_with_extracted_paths": pairs_extracted,
            "pairs_with_category": {c: pairs_cat.get(c, 0) for c in FOUR_CATEGORIES},
            "pairs_with_all_four_categories": pairs_all_four,
            "pairs_total": coverage.get("total_pairs", 0),
            "total_resources": coverage.get("total_resources", 0),
        },
        "passed": s2_passed,
    }

    # --- S3
    apparmor = cited.get("apparmor", {})
    missing = cited.get("missing_field", {})
    apparmor_ok = _probe_ok(apparmor)
    missing_ok = _probe_ok(missing) and (missing.get("cel") or {}).get("decision") == "error"
    cel_msgs = " ".join((missing.get("cel") or {}).get("messages") or [])
    missing_no_key = "no such key" in cel_msgs.lower()
    missing_ok = missing_ok and missing_no_key

    verified = []
    invalid = []
    for d in diffs_report.get("diffs") or []:
        reps = d.get("repetitions") or {}
        lruns = reps.get("legacy") or []
        cruns = reps.get("cel") or []
        ok = (
            len(lruns) == 2
            and len(cruns) == 2
            and d.get("repeats_per_cli") == 2
            and all(r.get("decision") == d.get("legacy_decision") for r in lruns)
            and all(r.get("decision") == d.get("cel_decision") for r in cruns)
            and d.get("legacy_decision") != d.get("cel_decision")
            and "tool_error" not in (d.get("legacy_decision"), d.get("cel_decision"))
            and d.get("repetitions_consistent") is True
            and d.get("source") in ("kyverno-policies", "giantswarm-kyverno-policies")
        )
        if ok:
            verified.append(d)
        else:
            invalid.append(d.get("id"))
    distinct_pairs = sorted({d.get("policy_pair_id") for d in verified})
    s3_passed = bool(apparmor_ok and missing_ok and len(verified) >= 5 and len(distinct_pairs) >= 5)
    s3 = {
        "id": "S3",
        "description": (
            "Rediscovers the cited AppArmor decision difference and missing-field error "
            "where reproducible (honestly state actual), and finds >=5 concrete minimized "
            "decision differences across real public policy pairs, each repeated 2/2 with "
            "pinned CLIs."
        ),
        "threshold": (
            "AppArmor cited difference reproduced and CEL missing-field error reproduced "
            "(2/2 consistent); >=5 minimized differences across >=5 distinct public pairs, "
            "each 2/2 consistent and preserving the difference"
        ),
        "observed": {
            "apparmor_reproduced": apparmor_ok,
            "apparmor_observed": apparmor.get("observed"),
            "missing_field_reproduced": missing_ok,
            "missing_field_observed": missing.get("observed"),
            "minimized_differences_verified": len(verified),
            "distinct_public_pairs": distinct_pairs,
            "invalid_diff_ids": invalid,
            "all_repetitions_consistent": all(
                d.get("repetitions_consistent") for d in diffs_report.get("diffs") or []
            ),
        },
        "passed": s3_passed,
    }

    # --- S4
    case_checks = ev["case_checks"]
    exported_cases = len(case_checks)
    legacy_live_passed = sum(1 for c in case_checks if c.get("legacy_live", {}).get("ok"))
    cel_live_passed = sum(1 for c in case_checks if c.get("cel_live", {}).get("ok"))
    files_ok = all(
        c.get("resource_exists") and c.get("legacy_files_exist") and c.get("cel_files_exist")
        for c in case_checks
    )
    required_reports_ok = all(ev["report_files_present"].values())
    s4_passed = bool(
        exported_cases >= 5
        and files_ok
        and legacy_live_passed == exported_cases
        and cel_live_passed == exported_cases
        and required_reports_ok
        and ev["cli_help_ok"]
        and ev["test_count"] >= 15
    )
    s4 = {
        "id": "S4",
        "description": (
            "Emits kyverno test-compatible cases/minimal YAML repros, CLI + checked-in "
            "JSON/CSV/Markdown reports + tests."
        ),
        "threshold": (
            ">=5 exported cases with resource + legacy/CEL kyverno test files, all pass "
            "live kyverno test with pinned CLIs; all JSON/CSV/Markdown reports present; "
            "CLI --help works; >=15 tests in tests/"
        ),
        "observed": {
            "exported_cases": exported_cases,
            "case_files_present": files_ok,
            "legacy_kyverno_test_passed": legacy_live_passed,
            "cel_kyverno_test_passed": cel_live_passed,
            "reports_present": ev["report_files_present"],
            "cli_help_ok": ev["cli_help_ok"],
            "tests_count": ev["test_count"],
        },
        "passed": s4_passed,
    }

    # --- Kill criteria
    k1_triggered = bool(pairs_both >= 50 and len(verified) < 3)
    k1 = {
        "id": "K1",
        "description": "Fewer than 3 real decision differences across 50 policy pairs.",
        "observed": {
            "pairs_both_forms_ok": pairs_both,
            "reproducible_minimized_differences": len(verified),
            "raw_pairs_with_differences": evaluation.get("summary", {}).get(
                "pairs_with_differences", 0
            ),
            "raw_difference_observations": evaluation.get("summary", {}).get(
                "difference_observations", 0
            ),
        },
        "triggered": k1_triggered,
    }
    k2_triggered = bool(
        not (legacy_version_ok and cel_version_ok)
        or not tools["legacy"]["sha_matches_record"]
        or not tools["cel"]["sha_matches_record"]
        or eval_counts["both_ok_pairs"] < 40
        or eval_counts["legacy_ok_pairs"] < 40
        or eval_counts["cel_ok_pairs"] < 40
    )
    k2 = {
        "id": "K2",
        "description": "Pinned CLIs cannot evaluate both forms.",
        "observed": {
            "legacy_version_ok": legacy_version_ok,
            "cel_version_ok": cel_version_ok,
            "legacy_pairs_ok": eval_counts["legacy_ok_pairs"],
            "cel_pairs_ok": eval_counts["cel_ok_pairs"],
            "both_forms_ok": eval_counts["both_ok_pairs"],
            "legacy_sha_matches_record": tools["legacy"]["sha_matches_record"],
            "cel_sha_matches_record": tools["cel"]["sha_matches_record"],
        },
        "triggered": k2_triggered,
    }
    k3_triggered = bool(
        prior.get("equivalent_tool_found", True)
        or not prior.get("conclusion")
        or len(prior.get("checked") or []) < 2
    )
    k3 = {
        "id": "K3",
        "description": "Kyverno ships an equivalent tool (documented).",
        "observed": {
            "equivalent_tool_found": prior.get("equivalent_tool_found"),
            "documented_surfaces": len(prior.get("checked") or []),
            "conclusion": prior.get("conclusion"),
        },
        "triggered": k3_triggered,
    }

    criteria = [s1, s2, s3, s4]
    kill_criteria = [k1, k2, k3]
    all_success = all(c["passed"] for c in criteria)
    kill_triggered = any(k["triggered"] for k in kill_criteria)
    return {
        "schema": 1,
        "criteria": criteria,
        "kill_criteria": kill_criteria,
        "all_success_passed": all_success,
        "kill_triggered": kill_triggered,
        "gate_passed": bool(all_success and not kill_triggered),
        "evidence": {
            "eval_counts": eval_counts,
            "pairs_total": coverage.get("total_pairs", 0),
            "minimized_count": len(verified),
        },
    }


def run_gate(root: Path, live: bool = True, write: bool = True) -> dict:
    ev = collect_evidence(root, live=live)
    gate = compute_gate(ev)
    if write:
        (root / "reports").mkdir(parents=True, exist_ok=True)
        (root / "reports" / "gate.json").write_text(json.dumps(gate, indent=2) + "\n")
    return gate


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--root", default=str(ROOT))
    ap.add_argument("--no-live", action="store_true")
    args = ap.parse_args()
    gate = run_gate(Path(args.root), live=not args.no_live)
    print(
        json.dumps(
            {
                "gate_passed": gate["gate_passed"],
                "all_success_passed": gate["all_success_passed"],
                "kill_triggered": gate["kill_triggered"],
                "criteria": [
                    {"id": c["id"], "passed": c["passed"], "observed": c["observed"]}
                    for c in gate["criteria"]
                ],
                "kill_criteria": [
                    {"id": k["id"], "triggered": k["triggered"], "observed": k["observed"]}
                    for k in gate["kill_criteria"]
                ],
            },
            indent=2,
        )
    )
    return 0 if gate["gate_passed"] else 1


if __name__ == "__main__":
    sys.exit(main())
