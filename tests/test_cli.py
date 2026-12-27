from __future__ import annotations

import json

import pytest
import yaml
from conftest import requires_clis

from policytwin.cli import main


def test_cli_help_and_pairs_listing(capsys):
    try:
        main(["--help"])
    except SystemExit as exc:
        assert exc.code == 0
    out = capsys.readouterr().out
    assert "Differential test generator" in out

    assert main(["pairs"]) == 0
    out = capsys.readouterr().out
    assert "gs-restrict-apparmor-profiles" in out
    assert "kp-disallow-latest-tag" in out


def test_cli_generate_writes_yaml_resources(tmp_path, capsys):
    rc = main(["generate", "gs-restrict-apparmor-profiles", "--out", str(tmp_path)])
    assert rc == 0
    files = list(tmp_path.glob("*.yaml"))
    assert len(files) >= 20
    names = {p.stem for p in files}
    assert "apparmor-annotation-localhost-foo" in names
    ann = yaml.safe_load((tmp_path / "apparmor-annotation-localhost-foo.yaml").read_text())
    assert (
        ann["metadata"]["annotations"]["container.apparmor.security.beta.kubernetes.io/app"]
        == "localhost/foo"
    )
    assert "wrote" in capsys.readouterr().out


def test_cli_summary_and_case(capsys):
    assert main(["summary"]) == 0
    summary = json.loads(capsys.readouterr().out)
    assert summary["coverage.json"]["total_pairs"] >= 40
    assert summary["diffs.json"]["selected_count"] >= 5

    assert main(["case", "d02"]) == 0
    out = capsys.readouterr().out
    assert "localhost/foo" in out


@requires_clis
@pytest.mark.live
def test_cli_versions_and_evaluate(capsys):
    assert main(["versions"]) == 0
    versions = json.loads(capsys.readouterr().out)
    assert versions["legacy"]["version"] == "1.19.2"
    assert (versions["cel"]["version"] or "").lstrip("v") == "1.20.0"

    assert main(["evaluate", "kp-disallow-latest-tag"]) == 0
    ev = json.loads(capsys.readouterr().out)
    assert ev["legacy_ok"] and ev["cel_ok"]
    assert ev["differences"]
