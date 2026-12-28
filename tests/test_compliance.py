"""Tests for prescryb.compliance's role notes."""

from __future__ import annotations

import asyncio
from typing import TYPE_CHECKING

from prescryb import compliance

if TYPE_CHECKING:
    import httpx
    import pytest


def test_missing_role_note_links_to_installation_instructions(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    async def role_missing(_client: httpx.AsyncClient, _role: str) -> bool:
        return False

    monkeypatch.setattr(compliance, "_role_exists", role_missing)

    refs = asyncio.run(compliance.map_finding("ssh"))

    assert refs
    for ref in refs:
        assert ref.role_path is None
        assert ref.note.endswith(
            "see https://github.com/konstruktoid/ansible-collection-hardening"
            "#installation to install it."
        )
