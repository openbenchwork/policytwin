"""policytwin command line interface."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .corpus import ROOT, load_corpus, load_pair
from .resources import extract_features, generate_resources, resource_to_yaml
from .runner import CEL_CLI, LEGACY_CLI, evaluate_pair, run_kyverno_test, tool_version


def _pair_ids() -> list[str]:
    return [p["id"] for p in load_corpus()["pairs"]]


def _find_pair(pair_id: str):
    for pair in load_corpus()["pairs"]:
        if pair["id"] == pair_id or pair["policy_name"] == pair_id:
            legacy, cel = load_pair(pair)
            return pair, legacy, cel
    raise SystemExit(f"unknown pair: {pair_id} (use `policytwin pairs`)")


def cmd_versions(_args) -> int:
    out = {
        "legacy": tool_version(LEGACY_CLI),
        "cel": tool_version(CEL_CLI),
    }
    print(json.dumps(out, indent=2))
    return 0


def cmd_pairs(args) -> int:
    corpus = load_corpus()
    if args.json:
        print(json.dumps(corpus["pairs"], indent=2))
        return 0
    for p in corpus["pairs"]:
        print(f"{p['id']}\t{p['source']}\t{p['legacy']['api_version']}\t{p['cel']['api_version']}")
    return 0


def cmd_generate(args) -> int:
    pair, legacy, cel = _find_pair(args.pair)
    features = extract_features(legacy, cel)
    resources = generate_resources(features)
    out_dir = Path(args.out) if args.out else None
    if out_dir:
        out_dir.mkdir(parents=True, exist_ok=True)
    for r in resources:
        if out_dir:
            (out_dir / f"{r['name']}.yaml").write_text(resource_to_yaml(r["doc"]))
        else:
            print(
                f"--- # categories={','.join(r['categories'])} paths={','.join(r['trigger_paths'])}"
            )
            print(resource_to_yaml(r["doc"]).rstrip())
    if args.out:
        print(f"wrote {len(resources)} resources for {pair['id']} to {out_dir}")
    return 0


def cmd_evaluate(args) -> int:
    pair, legacy, cel = _find_pair(args.pair)
    features = extract_features(legacy, cel)
    resources = generate_resources(features)
    ev = evaluate_pair(legacy, cel, [r["doc"] for r in resources])
    summary = {
        "pair": pair["id"],
        "resources": len(resources),
        "legacy_ok": ev["legacy"]["ok"],
        "cel_ok": ev["cel"]["ok"],
        "legacy_batch_error": ev["legacy"]["batch_error"],
        "cel_batch_error": ev["cel"]["batch_error"],
        "differences": [
            {
                "resource": d["resource"],
                "legacy_decision": d["legacy_decision"],
                "cel_decision": d["cel_decision"],
                "legacy_statuses": d["legacy_statuses"],
                "cel_statuses": d["cel_statuses"],
            }
            for d in ev["differences"]
        ],
    }
    print(json.dumps(summary, indent=2))
    return 0


def cmd_case(args) -> int:
    diffs = json.loads((ROOT / "reports" / "diffs.json").read_text())["diffs"]
    for d in diffs:
        if d["id"] == args.id or d["id"].startswith(args.id):
            print(d["minimized_yaml"].rstrip())
            return 0
    raise SystemExit(f"case not found: {args.id}")


def cmd_test_case(args) -> int:
    case_dir = Path(args.case_dir)
    if not case_dir.is_absolute():
        case_dir = ROOT / case_dir
    results = {}
    for form, cli in (("legacy", LEGACY_CLI), ("cel", CEL_CLI)):
        p = case_dir / form
        if p.exists():
            results[form] = run_kyverno_test(cli, p)
    print(json.dumps(results, indent=2))
    return 0 if all(v["ok"] for v in results.values()) and results else 1


def cmd_summary(_args) -> int:
    reports = ROOT / "reports"
    out = {}
    for name in ("coverage.json", "evaluation.json", "cited_findings.json", "diffs.json"):
        p = reports / name
        if p.exists():
            data = json.loads(p.read_text())
            if name == "coverage.json":
                out[name] = {
                    k: data[k]
                    for k in (
                        "total_pairs",
                        "pairs_both_forms_ok",
                        "pairs_with_all_four_categories",
                        "pairs_with_category",
                    )
                }
            elif name == "evaluation.json":
                out[name] = data["summary"]
            elif name == "cited_findings.json":
                out[name] = {
                    k: {
                        "reproduced": v.get("reproduced"),
                        "observed": v.get("observed"),
                    }
                    for k, v in data.items()
                }
            elif name == "diffs.json":
                out[name] = {
                    "selected_count": data["selected_count"],
                    "all_repetitions_consistent": data["all_repetitions_consistent"],
                    "ids": [d["id"] for d in data["diffs"]],
                }
    print(json.dumps(out, indent=2))
    return 0


def build_parser() -> argparse.ArgumentParser:
    ap = argparse.ArgumentParser(
        prog="policytwin",
        description="Differential test generator for Kyverno legacy vs CEL policies",
    )
    sub = ap.add_subparsers(dest="command", required=True)

    p = sub.add_parser("versions", help="show pinned Kyverno CLI versions")
    p.set_defaults(func=cmd_versions)

    p = sub.add_parser("pairs", help="list public policy pairs in the corpus")
    p.add_argument("--json", action="store_true")
    p.set_defaults(func=cmd_pairs)

    p = sub.add_parser("generate", help="generate boundary resources for one pair")
    p.add_argument("pair", help="pair id (e.g. gs-restrict-apparmor-profiles) or policy name")
    p.add_argument("--out", help="write YAML files to this directory")
    p.set_defaults(func=cmd_generate)

    p = sub.add_parser("evaluate", help="evaluate both policy forms for one pair")
    p.add_argument("pair")
    p.set_defaults(func=cmd_evaluate)

    p = sub.add_parser("case", help="print a minimized case resource YAML by id/prefix")
    p.add_argument("id")
    p.set_defaults(func=cmd_case)

    p = sub.add_parser("test-case", help="run kyverno test on an exported case directory")
    p.add_argument("case_dir")
    p.set_defaults(func=cmd_test_case)

    p = sub.add_parser("summary", help="summarize checked-in reports")
    p.set_defaults(func=cmd_summary)
    return ap


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
