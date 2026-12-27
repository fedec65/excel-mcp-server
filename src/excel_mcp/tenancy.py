"""Authenticated tenant context shared by the HTTP and path gates."""

from contextvars import ContextVar
from uuid import UUID

current_tenant: ContextVar[str | None] = ContextVar("current_tenant", default=None)


def parse_tenant_id(raw: bytes) -> str | None:
    """Return a canonical UUID, rejecting malformed or non-canonical values."""
    try:
        text = raw.decode("ascii")
        parsed = UUID(text)
        if parsed.int == 0:
            return None
        tenant_id = str(parsed)
    except (UnicodeDecodeError, ValueError):
        return None
    return tenant_id if text.lower() == tenant_id else None
