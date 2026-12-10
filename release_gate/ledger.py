"""Single-use approval receipts for the private release controller."""

from __future__ import annotations

import sqlite3
import time

from .oidc import VerifiedOidc


_SCHEMA = """
CREATE TABLE IF NOT EXISTS consumed_release_approvals (
    jti TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL UNIQUE,
    run_id INTEGER NOT NULL,
    run_attempt INTEGER NOT NULL,
    request_sha256 TEXT NOT NULL,
    kind TEXT NOT NULL,
    consumed_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, run_attempt)
) WITHOUT ROWID
"""


class ReplayError(ValueError):
    """An approval cannot be consumed safely."""


def initialize_ledger(connection: sqlite3.Connection) -> None:
    """Create the receipt table in private controller storage."""
    connection.execute(_SCHEMA)


def consume_oidc(connection: sqlite3.Connection, approval: VerifiedOidc) -> None:
    """Reserve all replay identifiers after the controller verifies live evidence.

    The caller owns the transaction and commits this insert with the pending
    operation's state change before using the approval.
    """
    if not connection.in_transaction:
        raise ReplayError("An active private controller transaction is required")
    now = int(time.time())
    if approval.expires_at <= now:
        raise ReplayError("The approval expired before it could be consumed")
    try:
        connection.execute(
            "INSERT INTO consumed_release_approvals "
            "(jti, request_id, run_id, run_attempt, request_sha256, kind, consumed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?)",
            (approval.jti, approval.request_id, approval.run_id, approval.run_attempt,
             approval.request_sha256, approval.kind, now),
        )
    except sqlite3.IntegrityError:
        raise ReplayError("The approval conflicts with a consumed token, pending request or run attempt") from None
