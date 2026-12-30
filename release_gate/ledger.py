"""Single-use approval receipts for the private release controller."""

from __future__ import annotations

import sqlite3
import time

from .review import ReviewedApproval


_SCHEMA = """
CREATE TABLE IF NOT EXISTS consumed_release_approvals (
    jti TEXT NOT NULL UNIQUE,
    request_id TEXT NOT NULL UNIQUE,
    run_id INTEGER NOT NULL,
    run_attempt INTEGER NOT NULL,
    request_sha512 TEXT NOT NULL,
    kind TEXT NOT NULL,
    environment_id INTEGER NOT NULL,
    reviewer_id INTEGER,
    consumed_at INTEGER NOT NULL,
    PRIMARY KEY (run_id, run_attempt)
) WITHOUT ROWID
"""


class ReplayError(ValueError):
    """An approval cannot be consumed safely."""


def initialize_ledger(connection: sqlite3.Connection) -> None:
    """Create the receipt table in private controller storage."""
    fields = list(connection.execute("PRAGMA table_info(consumed_release_approvals)"))
    columns = {row[1] for row in fields}
    if any(row[1] == "reviewer_id" and row[3] for row in fields):
        raise ReplayError("Operator authorization requires a fresh release authorization database")
    if columns and "request_sha512" not in columns:
        raise ReplayError("The approval ledger requires a fresh release authorization database")
    connection.execute(_SCHEMA)


def consume_oidc(connection: sqlite3.Connection, review: ReviewedApproval) -> None:
    """Reserve all replay identifiers for an approval with a verified live review.

    The caller owns the transaction and commits this insert with the pending
    operation's state change before using the approval.
    """
    if not connection.in_transaction:
        raise ReplayError("An active private controller transaction is required")
    if not isinstance(review, ReviewedApproval):
        raise ReplayError("A verified live review is required")
    approval = review.identity
    now = int(time.time())
    if approval.expires_at <= now:
        raise ReplayError("The approval expired before it could be consumed")
    try:
        connection.execute(
            "INSERT INTO consumed_release_approvals "
            "(jti, request_id, run_id, run_attempt, request_sha512, kind, environment_id, reviewer_id, consumed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (approval.jti, approval.request_id, approval.run_id, approval.run_attempt,
             approval.request_sha512, approval.kind, review.environment_id, review.reviewer_id, now),
        )
    except sqlite3.IntegrityError:
        raise ReplayError("The approval conflicts with a consumed token, pending request or run attempt") from None
