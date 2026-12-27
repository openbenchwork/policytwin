"""Load the checked-in pinned corpus of policy pairs."""

from __future__ import annotations

import json
from pathlib import Path

import yaml

ROOT = Path(__file__).resolve().parents[2]
POLICIES_DIR = ROOT / "policies"
CORPUS_PATH = POLICIES_DIR / "corpus.json"


def load_corpus(root: Path | None = None) -> dict:
    root = root or ROOT
    path = root / "policies" / "corpus.json"
    return json.loads(path.read_text())


def load_yaml(path: Path) -> dict:
    docs = [d for d in yaml.safe_load_all(path.read_text()) if isinstance(d, dict)]
    if not docs:
        raise ValueError(f"no YAML document in {path}")
    return docs[0]


def load_pair(pair: dict, root: Path | None = None) -> tuple[dict, dict]:
    root = root or ROOT
    legacy = load_yaml(root / pair["legacy"]["path"])
    cel = load_yaml(root / pair["cel"]["path"])
    return legacy, cel


def iter_pairs(root: Path | None = None):
    corpus = load_corpus(root)
    root = root or ROOT
    for pair in corpus["pairs"]:
        legacy, cel = load_pair(pair, root)
        yield pair, legacy, cel
