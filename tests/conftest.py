from __future__ import annotations

import pytest

from policytwin.runner import CEL_CLI, LEGACY_CLI


def clis_available() -> bool:
    return LEGACY_CLI.exists() and CEL_CLI.exists()


requires_clis = pytest.mark.skipif(
    not clis_available(), reason="pinned Kyverno CLIs not installed under .runtime/bin"
)
