from pathlib import Path
from typing import Any

import pytest

from excel_mcp.errors import PathNotAllowedError
from excel_mcp.paths import PathPolicy
from excel_mcp.server.http import BearerTokenMiddleware
from excel_mcp.tenancy import parse_tenant_id

TENANT_A = "a1b2c3d4-e5f6-4a7b-8c9d-0e1f2a3b4c5d"
TENANT_B = "b2c3d4e5-f6a7-5b8c-9d0e-1f2a3b4c5d6e"


def _set_tenant(value: str | None):
    from excel_mcp.tenancy import current_tenant

    return current_tenant.set(value)


def test_tenant_paths_are_rooted_and_accept_absolute_paths_inside(tmp_path: Path) -> None:
    policy = PathPolicy([tmp_path], tenant_scoped=True)
    token = _set_tenant(TENANT_A)
    try:
        assert policy.resolve("same.xlsx") == tmp_path / TENANT_A / "same.xlsx"
        inside = tmp_path / TENANT_A / "inside.xlsx"
        assert policy.resolve(str(inside)) == inside
        with pytest.raises(PathNotAllowedError, match="outside"):
            policy.resolve(str(tmp_path / TENANT_B / "other.xlsx"))
    finally:
        token.var.reset(token)


def test_tenant_paths_fail_closed_without_context(tmp_path: Path) -> None:
    policy = PathPolicy([tmp_path], tenant_scoped=True)
    with pytest.raises(PathNotAllowedError, match="tenant"):
        policy.resolve("same.xlsx")


def test_tenant_paths_reject_traversal_and_symlink_escape(tmp_path: Path) -> None:
    root = tmp_path / TENANT_A
    root.mkdir()
    outside = tmp_path / "outside"
    outside.mkdir()
    try:
        (root / "link").symlink_to(outside, target_is_directory=True)
    except OSError:
        pytest.skip("symlinks are not available")

    policy = PathPolicy([tmp_path], tenant_scoped=True)
    token = _set_tenant(TENANT_A)
    try:
        with pytest.raises(PathNotAllowedError, match="outside"):
            policy.resolve("../escape.xlsx")
        with pytest.raises(PathNotAllowedError, match="outside"):
            policy.resolve("link/escape.xlsx")
    finally:
        token.var.reset(token)


@pytest.mark.parametrize("raw", [TENANT_A.encode(), TENANT_A.upper().encode()])
def test_parse_tenant_id_accepts_canonical_uuids(raw: bytes) -> None:
    assert parse_tenant_id(raw) == TENANT_A


@pytest.mark.parametrize(
    "raw",
    [
        b"",
        b"not-a-uuid",
        TENANT_A.replace("-", "").encode(),
        b"{" + TENANT_A.encode() + b"}",
        b" " + TENANT_A.encode(),
        TENANT_A.encode() + b" ",
        b"\xff",
        b"00000000-0000-0000-0000-000000000000",
    ],
)
def test_parse_tenant_id_rejects_non_canonical_or_nil_values(raw: bytes) -> None:
    assert parse_tenant_id(raw) is None


def test_bearer_middleware_rejects_an_empty_configured_token() -> None:
    async def app(scope: Any, receive: Any, send: Any) -> None:
        pass

    with pytest.raises(ValueError, match="non-empty"):
        BearerTokenMiddleware(app, "")


@pytest.mark.parametrize(
    "raw",
    [
        "a\x00b.xlsx",
        r"\\?\C:\a.xlsx",
        r"\\10.255.255.1\share\a.xlsx",
        "NUL.xlsx",
        "book.xlsx:stream",
    ],
)
def test_tenant_paths_reuse_all_file_safety_gates(tmp_path: Path, raw: str) -> None:
    policy = PathPolicy([tmp_path], tenant_scoped=True)
    token = _set_tenant(TENANT_A)
    try:
        with pytest.raises(PathNotAllowedError):
            policy.resolve(raw)
    finally:
        token.var.reset(token)
