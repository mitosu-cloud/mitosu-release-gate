"""Authorize one privately registered release or promotion."""

from __future__ import annotations

from dataclasses import dataclass
import hashlib
from pathlib import Path
import sqlite3
from typing import Callable
import uuid

from .envelope import MAX_REQUEST_BYTES, unseal_for_pending_request
from .ledger import consume_oidc, initialize_ledger
from .oidc import SHA40, _json_object, verify_oidc
from .request import RequestError, canonical_json, validate_promotion_facts, validate_release_facts
from .review import ReviewedApproval, verify_live_review


_CREATE_PENDING = """
CREATE TABLE IF NOT EXISTS pending_release_operations (
    request_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL CHECK (kind IN ('release', 'promotion')),
    gate_run_id INTEGER NOT NULL UNIQUE,
    workflow_sha TEXT NOT NULL,
    certificate_sha512 TEXT NOT NULL UNIQUE,
    facts BLOB NOT NULL,
    evidence_sha512 TEXT
) WITHOUT ROWID
"""
_SELECT_PENDING = """
SELECT kind, gate_run_id, workflow_sha, certificate_sha512, facts
FROM pending_release_operations
WHERE request_id = ? AND evidence_sha512 IS NULL
"""


class ControllerError(ValueError):
    """The incoming approval cannot advance the private operation."""


@dataclass(frozen=True, slots=True)
class PendingOperation:
    request_id: str
    kind: str
    gate_run_id: int
    workflow_sha: str
    certificate: bytes
    facts: bytes


@dataclass(frozen=True, slots=True)
class CommittedApproval:
    review: ReviewedApproval
    evidence_sha512: str


def initialize_controller(connection: sqlite3.Connection) -> None:
    """Initialize both tables in the same private SQLite database."""
    columns = {row[1] for row in connection.execute("PRAGMA table_info(pending_release_operations)")}
    if columns and "certificate_sha512" not in columns:
        raise ControllerError("The pending operations require a fresh release authorization database")
    initialize_ledger(connection)
    connection.execute(_CREATE_PENDING)


def register_pending(connection: sqlite3.Connection, operation: PendingOperation) -> None:
    """Record facts from private dispatch state in the caller's transaction."""
    try:
        identifier = uuid.UUID(operation.request_id)
    except (ValueError, AttributeError, TypeError):
        raise ControllerError("Invalid pending operation ID") from None
    if (identifier.version != 4 or str(identifier) != operation.request_id
            or operation.kind not in ("release", "promotion")
            or type(operation.gate_run_id) is not int or not 0 < operation.gate_run_id < 2**63
            or not isinstance(operation.workflow_sha, str) or not SHA40.fullmatch(operation.workflow_sha)
            or not isinstance(operation.certificate, bytes) or not 1 <= len(operation.certificate) <= 16_384
            or not isinstance(operation.facts, bytes) or not 1 <= len(operation.facts) <= MAX_REQUEST_BYTES):
        raise ControllerError("Invalid private operation")
    facts = _json_object(operation.facts)
    if canonical_json(facts) != operation.facts:
        raise ControllerError("Private operation facts must use canonical JSON")
    if operation.kind == "release":
        try:
            validate_release_facts(facts)
        except RequestError as error:
            raise ControllerError(f"Invalid private release: {error}") from error
    try:
        connection.execute("""
            INSERT INTO pending_release_operations
                (request_id, kind, gate_run_id, workflow_sha, certificate_sha512, facts)
            VALUES (?, ?, ?, ?, ?, ?)
        """, (operation.request_id, operation.kind, operation.gate_run_id, operation.workflow_sha,
              hashlib.sha512(operation.certificate).hexdigest(), operation.facts))
    except sqlite3.IntegrityError:
        raise ControllerError("The pending request, dispatch or recipient is already registered") from None


def _pending(connection, request_id):
    row = connection.execute(_SELECT_PENDING, (request_id,)).fetchone()
    if row is None:
        raise ControllerError("The private operation is missing or already authorized")
    return tuple(row)


def authorize_pending(
    connection: sqlite3.Connection,
    *,
    request_id: str,
    request_bytes: bytes,
    ciphertext: bytes,
    recipient_certificate: bytes,
    recipient_key: Path,
    gate_read_token: str,
    verify_private_evidence: Callable[[str, bytes], bytes],
    openssl: str = "openssl",
) -> CommittedApproval:
    """Commit one approval after authenticating the gate and checking private evidence.

    The controller selects the request ID, certificate and key from private
    state. The callback verifies current private evidence for the exact
    registered operation and returns the accepted evidence bytes.
    """
    if connection.in_transaction:
        raise ControllerError("Authorization requires a connection without an active transaction")

    pending = _pending(connection, request_id)
    kind, dispatched_run, workflow_sha, certificate_sha512, facts = pending
    if hashlib.sha512(recipient_certificate).hexdigest() != certificate_sha512:
        raise ControllerError("The private recipient differs from the registered certificate")
    if not 1 <= len(request_bytes) <= MAX_REQUEST_BYTES:
        raise ControllerError("Invalid public request size")
    request = _json_object(request_bytes)
    gate = request.get("gate")
    supplied_facts = request.get(kind)
    if (request.get("kind") != kind or not isinstance(gate, dict)
            or type(gate.get("run_id")) is not int or gate["run_id"] != dispatched_run
            or type(gate.get("run_attempt")) is not int or gate["run_attempt"] != 1
            or not isinstance(supplied_facts, dict) or canonical_json(supplied_facts) != facts):
        raise ControllerError("The public request differs from the private dispatch")
    try:
        if kind == "release":
            validate_release_facts(supplied_facts)
        else:
            validate_promotion_facts(supplied_facts)
    except RequestError as error:
        raise ControllerError(f"Invalid private {kind}: {error}") from error

    envelope = unseal_for_pending_request(
        ciphertext, accepted_request=request_bytes, pending_request_id=request_id, pending_kind=kind,
        recipient_certificate=recipient_certificate, recipient_key=recipient_key, openssl=openssl,
    )
    identity = verify_oidc(envelope, request_bytes, pinned_workflow_sha=workflow_sha, openssl=openssl)
    review = verify_live_review(identity, request_bytes, read_token=gate_read_token)
    evidence = verify_private_evidence(kind, facts)
    if not isinstance(evidence, bytes) or not evidence:
        raise ControllerError("Private evidence verification did not return accepted evidence bytes")
    digest = hashlib.sha512(evidence).hexdigest()
    # Private evidence verification may outlast the GitHub approval or protections.
    if verify_live_review(identity, request_bytes, read_token=gate_read_token) != review:
        raise ControllerError("The live review changed during private evidence verification")

    connection.execute("BEGIN IMMEDIATE")
    try:
        if _pending(connection, request_id) != pending:
            raise ControllerError("The private operation changed during verification")
        consume_oidc(connection, review)
        connection.execute(
            "UPDATE pending_release_operations SET evidence_sha512 = ? WHERE request_id = ?",
            (digest, request_id),
        )
        connection.execute("COMMIT")
    except BaseException:
        if connection.in_transaction:
            connection.execute("ROLLBACK")
        raise
    return CommittedApproval(review, digest)
