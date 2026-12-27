from __future__ import annotations

from policytwin.runner import (
    _outcome_from_raw,
    _parse_report,
    canonical_json,
    parse_version_output,
    sha256_text,
)


def test_parse_report_finds_json_after_warning_line():
    stdout = (
        "Warning: kyverno.io/v1 ClusterPolicy is deprecated\n"
        '{"kind":"ClusterReport","results":[{"result":"fail","resources":[{"name":"p1"}]}]}\n'
    )
    report = _parse_report(stdout)
    assert report is not None
    assert report["results"][0]["result"] == "fail"


def test_outcome_priority_error_over_deny_over_allow():
    assert _outcome_from_raw([{"result": "pass"}])["decision"] == "allow"
    assert _outcome_from_raw([{"result": "fail"}])["decision"] == "deny"
    assert _outcome_from_raw([{"result": "warn"}])["decision"] == "deny"
    assert _outcome_from_raw([{"result": "skip"}])["decision"] == "allow"
    assert _outcome_from_raw([])["decision"] == "allow"
    mixed = _outcome_from_raw([{"result": "pass"}, {"result": "fail"}, {"result": "error"}])
    assert mixed["decision"] == "error"
    assert mixed["statuses"] == ["error", "fail", "pass"]


def test_version_parser_handles_v_prefix_and_plain():
    assert parse_version_output("Version: 1.19.2\nTime: x") == "1.19.2"
    assert parse_version_output("Version: v1.20.0\nTime: x") == "v1.20.0"
    assert parse_version_output("no version here") is None


def test_canonical_json_and_sha_are_stable():
    a = {"b": 1, "a": [2, 3]}
    b = {"a": [2, 3], "b": 1}
    assert canonical_json(a) == canonical_json(b)
    assert sha256_text(canonical_json(a)) == sha256_text(canonical_json(b))
    assert len(sha256_text("x")) == 64
