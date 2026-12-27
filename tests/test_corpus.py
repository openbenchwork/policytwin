from __future__ import annotations

from collections import Counter

from policytwin.corpus import iter_pairs, load_corpus, load_pair


def test_corpus_has_at_least_40_public_pairs():
    corpus = load_corpus()
    assert corpus["pair_count"] == len(corpus["pairs"])
    assert corpus["pair_count"] >= 40
    counts = Counter(p["source"] for p in corpus["pairs"])
    assert counts["kyverno-policies"] >= 40
    assert counts["giantswarm-kyverno-policies"] >= 10


def test_corpus_sources_are_pinned_commits():
    corpus = load_corpus()
    sources = corpus["sources"]
    assert len(sources["kyverno-policies"]["commit"]) == 40
    assert len(sources["giantswarm-kyverno-policies"]["commit"]) == 40
    assert sources["kyverno-policies"]["license"] == "Apache-2.0"
    assert sources["giantswarm-kyverno-policies"]["license"] == "Apache-2.0"


def test_every_pair_loads_as_legacy_and_cel_validation_policy():
    seen = set()
    for pair, legacy, cel in iter_pairs():
        assert pair["id"] not in seen
        seen.add(pair["id"])
        assert legacy["kind"] == "ClusterPolicy"
        assert legacy["apiVersion"].startswith("kyverno.io/")
        assert cel["kind"] == "ValidatingPolicy"
        assert cel["apiVersion"].startswith("policies.kyverno.io/")
        assert legacy["metadata"]["name"] == cel["metadata"]["name"] == pair["policy_name"]
        for rule in legacy["spec"]["rules"]:
            validate = rule.get("validate") or {}
            assert "cel" not in validate, f"legacy pair {pair['id']} contains CEL validate"
        assert cel["spec"].get("validations"), f"{pair['id']} has no CEL validations"
    assert len(seen) >= 40


def test_load_pair_roundtrip_by_id():
    corpus = load_corpus()
    pair = next(p for p in corpus["pairs"] if p["id"] == "gs-restrict-apparmor-profiles")
    legacy, cel = load_pair(pair)
    assert "AppArmor" in str(legacy)
    assert "appArmorProfile" in str(cel)
