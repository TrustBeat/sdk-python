"""TrustBeat HTTP client — zero runtime dependencies (stdlib only)."""

from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

from ._exceptions import AuthError, NotFoundError, QuotaError, RateLimitError, TrustBeatError
from ._models import (
    AnchorJob, AnchorProof, BatchSubmission, BatchStatus,
    AiDecisionJob, AiDecisionMetadata, AiDecisionProof,
    VerificationReport, VerificationJob, CertificateValidationResult,
    _parse_anchor_job, _parse_proof, _parse_batch_submission, _parse_batch_status,
    _parse_ai_decision_job, _parse_ai_decision_proof,
    _parse_verification_report, _parse_verification_job, _parse_cert_validation_result,
    SignaturePreservationRecord, SignaturePreservationReport,
    _parse_signature_preservation_record, _parse_signature_preservation_report,
    _parse_signature_preservation_deletion, SignaturePreservationDeletion,
    IdentitySession, IdentitySessionResult, _parse_identity_session, _parse_identity_session_result,
)
from ._verify import verify_proof

_DEFAULT_BASE_URL = "https://api.trustbeat.eu"
_SDK_VERSION = "0.6.0"

#: Most hashes one ``anchor_batch`` call may carry — the API's limit.
MAX_BATCH_SIZE = 1000

#: A 429 asking to wait longer than this is raised at once rather than slept through.
_MAX_RETRY_WAIT_SECS = 60.0


def _retry_after_secs(exc: urllib.error.HTTPError) -> float | None:
    """The ``Retry-After`` header in seconds, or None when absent or not a number.

    TrustBeat sends whole seconds; the HTTP-date form is not used, so it falls back to backoff.
    """
    value = exc.headers.get("Retry-After") if exc.headers is not None else None
    if value is None:
        return None
    try:
        return max(0.0, float(value))
    except ValueError:
        return None


class TrustBeat:
    """
    TrustBeat API client.

    Authenticate with an API key from your dashboard::

        from trustbeat import TrustBeat

        tb = TrustBeat(api_key="tb_live_...")

    All methods raise subclasses of :exc:`TrustBeatError` on failure.
    """

    def __init__(
        self,
        api_key: str,
        *,
        base_url: str = _DEFAULT_BASE_URL,
        timeout: float = 30.0,
        max_retries: int = 2,
    ) -> None:
        """
        :param max_retries: How many times a rate-limited (HTTP 429) request is retried,
            waiting the ``Retry-After`` the server sends (1 s, 2 s, 4 s … if it sends none).
            ``0`` disables retrying. Only 429 is retried: the API refuses a rate-limited
            submission before queuing it, so a retry cannot anchor a hash twice.
        """
        if not api_key:
            raise ValueError("api_key must not be empty")
        if max_retries < 0:
            raise ValueError("max_retries must not be negative")
        self._api_key = api_key
        self._base_url = base_url.rstrip("/")
        self._timeout = timeout
        self._max_retries = max_retries

    # ── Anchoring ─────────────────────────────────────────────────────────────

    def anchor(
        self,
        sha256_hex: str,
        *,
        client_ref: str | None = None,
        description: str | None = None,
        callback_url: str | None = None,
    ) -> AnchorJob:
        """
        Submit a SHA-256 hash for batch anchoring.

        Returns immediately with a tracking ID (202 Accepted). The hash will
        be included in the next Merkle batch (~10 minutes). Use
        :meth:`anchor_wait` to block until the proof is ready, or poll with
        :meth:`get_proof`.

        :param sha256_hex: Lowercase hex-encoded SHA-256 digest of the content.
        :param client_ref: Optional reference tag stored with the anchor.
        :param description: Optional human-readable description.
        :param callback_url: Optional webhook URL called when anchoring completes.
        """
        body: dict[str, Any] = {"hash": sha256_hex, "hash_algorithm": "SHA-256"}
        if client_ref is not None:
            body["client_ref"] = client_ref
        if description is not None:
            body["description"] = description
        if callback_url is not None:
            body["callback_url"] = callback_url
        data = self._request("POST", "/v1/anchor", body)
        return _parse_anchor_job(data)

    def anchor_file(
        self,
        path: str | os.PathLike,
        *,
        client_ref: str | None = None,
        description: str | None = None,
        callback_url: str | None = None,
    ) -> AnchorJob:
        """
        Hash a local file with SHA-256 and submit it for anchoring.

        The file is read in 64 KB chunks and hashed entirely in memory —
        it is **never uploaded**. Only the 64-character hex digest is sent
        to the TrustBeat API.

        ``description`` defaults to the filename if not provided.

        :param path: Path to the file to anchor.
        :param client_ref: Optional reference tag stored with the anchor.
        :param description: Human-readable label; defaults to the filename.
        :param callback_url: Optional webhook URL called when anchoring completes.
        """
        path = os.fspath(path)
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(65536), b""):
                h.update(chunk)
        sha256_hex = h.hexdigest()
        if description is None:
            description = os.path.basename(path)
        return self.anchor(
            sha256_hex,
            client_ref=client_ref,
            description=description,
            callback_url=callback_url,
        )

    def anchor_file_wait(
        self,
        path: str | os.PathLike,
        *,
        client_ref: str | None = None,
        description: str | None = None,
        callback_url: str | None = None,
        timeout: float = 660.0,
        poll_interval: float = 10.0,
    ) -> AnchorProof:
        """
        Hash a file, submit for anchoring, and block until the proof is ready.

        Convenience wrapper around :meth:`anchor_file` + :meth:`anchor_wait`.

        :param path: Path to the file to anchor.
        :param timeout: Maximum seconds to wait for proof (default 660 = 11 min).
        :param poll_interval: Seconds between polls (default 10).
        """
        job = self.anchor_file(
            path,
            client_ref=client_ref,
            description=description,
            callback_url=callback_url,
        )
        return self.anchor_wait(job.id, timeout=timeout, poll_interval=poll_interval)

    def anchor_batch(
        self,
        sha256_hashes: list[str],
        *,
        callback_url: str | None = None,
    ) -> BatchSubmission:
        """
        Submit up to 1,000 SHA-256 hashes in a single request.

        The submission is all-or-nothing: if the call fails, none of the hashes was queued.
        Servers deployed before 2026-09-26 accept at most 100 and answer a larger batch with 400.

        Returns a :class:`BatchSubmission` with a ``submission_id`` that groups all
        items. Use :meth:`anchor_batch_wait` to block until all proofs are ready.

        :param sha256_hashes: List of lowercase hex-encoded SHA-256 digests.
        :param callback_url: Optional webhook URL called when each hash anchors.
        """
        if not sha256_hashes:
            return BatchSubmission(submission_id="", items=[])
        if len(sha256_hashes) > MAX_BATCH_SIZE:
            raise ValueError(f"anchor_batch accepts at most {MAX_BATCH_SIZE} hashes per call")
        items: list[dict[str, Any]] = [
            {"hash": h, "hash_algorithm": "SHA-256"} for h in sha256_hashes
        ]
        if callback_url is not None:
            for item in items:
                item["callback_url"] = callback_url
        data = self._request("POST", "/v1/anchor/batch", {"hashes": items})
        return _parse_batch_submission(data)

    def get_batch_status(self, submission_id: str) -> BatchStatus:
        """
        Return anchored/pending counts for a batch submission.

        :param submission_id: The ``submission_id`` returned by :meth:`anchor_batch`.
        """
        data = self._request("GET", f"/v1/anchor/batch/{submission_id}/status")
        return _parse_batch_status(data)

    def get_batch_proofs(self, submission_id: str) -> list[AnchorProof]:
        """
        Return all anchored inclusion proofs for a batch submission.

        :param submission_id: The ``submission_id`` returned by :meth:`anchor_batch`.
        """
        data = self._request("GET", f"/v1/anchor/batch/{submission_id}/proofs")
        return [_parse_proof(p) for p in data.get("proofs", [])]

    def anchor_batch_wait(
        self,
        submission: "BatchSubmission | str",
        *,
        timeout: float = 900.0,
        poll_interval: float = 15.0,
    ) -> list[AnchorProof]:
        """
        Block until all hashes in a batch submission are anchored, then return proofs.

        :param submission: A :class:`BatchSubmission` or a raw ``submission_id`` string.
        :param timeout: Maximum seconds to wait (default 900 = 15 min).
        :param poll_interval: Seconds between polls (default 15).
        """
        sid = submission if isinstance(submission, str) else submission.submission_id
        deadline = time.monotonic() + timeout
        while True:
            status = self.get_batch_status(sid)
            if status.pending == 0 and status.total > 0:
                return self.get_batch_proofs(sid)
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Batch submission {sid!r} not fully anchored within {timeout}s."
                )
            time.sleep(min(poll_interval, remaining))

    async def anchor_batch_wait_async(
        self,
        submission: "BatchSubmission | str",
        *,
        timeout: float = 900.0,
        poll_interval: float = 15.0,
    ) -> list[AnchorProof]:
        """
        Async wrapper around :meth:`anchor_batch_wait` — runs in a thread pool.
        """
        import asyncio
        return await asyncio.to_thread(
            self.anchor_batch_wait,
            submission,
            timeout=timeout,
            poll_interval=poll_interval,
        )

    def get_proof(self, tracking_id: str) -> AnchorProof | None:
        """
        Fetch the inclusion proof for a previously submitted hash.

        Returns ``None`` if the hash is still pending (not yet anchored).
        Raises :exc:`NotFoundError` if the tracking ID is unknown.
        """
        data = self._request("GET", f"/v1/anchor/{tracking_id}/proof")
        if data.get("status") == "pending":
            return None
        return _parse_proof(data)

    def anchor_wait(
        self,
        tracking_id: str,
        *,
        timeout: float = 660.0,
        poll_interval: float = 10.0,
    ) -> AnchorProof:
        """
        Block until the inclusion proof is ready, then return it.

        Polls every ``poll_interval`` seconds (default 10). Raises
        :exc:`TimeoutError` if the proof is not available within ``timeout``
        seconds (default 660 — slightly longer than one batch cycle).

        :param tracking_id: ID returned by :meth:`anchor`.
        :param timeout: Maximum seconds to wait.
        :param poll_interval: Seconds between polls.
        """
        deadline = time.monotonic() + timeout
        while True:
            proof = self.get_proof(tracking_id)
            if proof is not None:
                return proof
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"Proof for {tracking_id!r} not ready within {timeout}s. "
                    "The batch cycle runs every ~10 minutes."
                )
            time.sleep(min(poll_interval, remaining))

    def verify(self, proof: AnchorProof) -> bool:
        """
        Verify a Merkle inclusion proof locally.

        Pure Python — no network call. Re-derives the Merkle root from the
        leaf hash and proof path, and compares it to the stored root using
        a constant-time equality check.

        Returns ``True`` if valid, ``False`` if the proof does not check out.
        Raises :exc:`VerificationError` on malformed input.
        """
        return verify_proof(proof)

    # ── AI Act Audit Anchoring ─────────────────────────────────────────────────

    def anchor_ai_decision(
        self,
        input_hash: str,
        output_hash: str,
        metadata: AiDecisionMetadata,
        *,
        callback_url: str | None = None,
    ) -> AiDecisionJob:
        """
        Submit an AI decision for EU AI Act Article 12 anchoring.

        Privacy-safe: only hashes are sent to TrustBeat — raw input data and model
        outputs are never uploaded.

        Returns immediately with a tracking ID (202 Accepted). Use
        :meth:`anchor_ai_decision_wait` to block until the proof is ready, or poll
        with :meth:`get_ai_decision_proof`.

        :param input_hash: SHA-256 hex digest of the model input (64 lowercase hex chars).
        :param output_hash: SHA-256 hex digest of the model output/decision (64 hex chars).
        :param metadata: Decision metadata (model ID, risk category, oversight flag, etc.).
        :param callback_url: Optional webhook URL called when anchoring completes.
        """
        body: dict[str, Any] = {
            "input_hash": input_hash,
            "output_hash": output_hash,
            "metadata": {
                "model_id": metadata.model_id,
                "system_name": metadata.system_name,
                "risk_category": metadata.risk_category,
                "decision_type": metadata.decision_type,
                "human_oversight": metadata.human_oversight,
                "time_envelope": {
                    "started_at": metadata.time_envelope.started_at,
                    "completed_at": metadata.time_envelope.completed_at,
                },
                **({"model_version": metadata.model_version} if metadata.model_version else {}),
                **({"operator_id": metadata.operator_id} if metadata.operator_id else {}),
                **({"deployment_env": metadata.deployment_env} if metadata.deployment_env else {}),
                **({"external_ref": metadata.external_ref} if metadata.external_ref else {}),
                **({"decision_outcome": metadata.decision_outcome} if metadata.decision_outcome else {}),
                **({"model_artifact_hash": metadata.model_artifact_hash} if metadata.model_artifact_hash else {}),
                **({"data_subject_category": metadata.data_subject_category} if metadata.data_subject_category else {}),
            },
        }
        if callback_url is not None:
            body["callback_url"] = callback_url
        data = self._request("POST", "/v1/ai/decisions/anchor", body)
        return _parse_ai_decision_job(data)

    def get_ai_decision_proof(self, tracking_id: str) -> AiDecisionProof | None:
        """
        Fetch the verification result for a previously submitted AI decision.

        Returns ``None`` if the decision is still pending (not yet anchored) —
        i.e. the endpoint reports ``verification_status="PENDING"`` or the
        decision is not yet anchored. Raises :exc:`NotFoundError` if the
        tracking ID is unknown.
        """
        from ._exceptions import NotFoundError
        try:
            data = self._request("GET", f"/v1/ai/decisions/verify/{tracking_id}")
            # While the decision is submitted but not yet anchored the endpoint
            # returns 200 with verification_status="PENDING" and no proof. Treat
            # that as "not ready yet" so callers can poll until VERIFIED/FAILED.
            if data.get("verification_status") == "PENDING":
                return None
            return _parse_ai_decision_proof(data)
        except NotFoundError as exc:
            if exc.error_code == "NOT_ANCHORED":
                return None
            raise

    def anchor_ai_decision_wait(
        self,
        tracking_id: str,
        *,
        timeout: float = 660.0,
        poll_interval: float = 10.0,
    ) -> AiDecisionProof:
        """
        Block until the AI decision proof is ready, then return it.

        :param tracking_id: ID returned by :meth:`anchor_ai_decision`.
        :param timeout: Maximum seconds to wait (default 660 — slightly over one batch cycle).
        :param poll_interval: Seconds between polls (default 10).
        """
        deadline = time.monotonic() + timeout
        while True:
            proof = self.get_ai_decision_proof(tracking_id)
            if proof is not None:
                return proof
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(
                    f"AI decision proof for {tracking_id!r} not ready within {timeout}s. "
                    "The batch cycle runs every ~10 minutes."
                )
            time.sleep(min(poll_interval, remaining))

    def export_ai_decision(self, tracking_id: str) -> bytes:
        """
        Download a portable AI Act proof bundle (``bundle_type="trustbeat.ai.proof"``).

        Returns the raw JSON bundle bytes — write them to a ``.json`` file for
        offline verification. Raises :exc:`NotFoundError` if the ID is unknown
        or the decision is not yet anchored.

        :param tracking_id: ID returned by :meth:`anchor_ai_decision`.
        :returns: Raw proof-bundle bytes.
        """
        raw = self._request_raw("GET", f"/v1/ai/decisions/{tracking_id}/export")
        return raw["body"]

    # ── Signature & certificate verification ──────────────────────────────────

    def verify_signature(
        self,
        document: bytes,
        format: str,
        *,
        callback_url: str | None = None,
    ) -> VerificationReport:
        """
        Verify eIDAS electronic signatures on a document.

        Validates PAdES (PDF), CAdES (CMS), or XAdES (XML) signatures against
        the EU Trusted List (EUTL). Returns a full report with per-signature
        details, qualification status, revocation status, and a top-level verdict.

        The document bytes are base64-encoded before transmission and are
        **never stored** — only the SHA-256 hash is retained.

        :param document: Raw document bytes.
        :param format: Signature format — "pades", "cades", or "xades".
        :param callback_url: Optional webhook URL.
        """
        import base64 as _b64
        body: dict[str, Any] = {
            "document_base64": _b64.b64encode(document).decode(),
            "format": format,
        }
        if callback_url is not None:
            body["callback_url"] = callback_url
        data = self._request("POST", "/v1/verify/signature", body)
        return _parse_verification_report(data)

    def verify_and_anchor(
        self,
        document: bytes,
        format: str,
        *,
        callback_url: str | None = None,
    ) -> VerificationJob:
        """
        Verify eIDAS signatures and anchor the verification event.

        Same as :meth:`verify_signature` with ``anchor=True``: returns
        immediately with a tracking ID (202 Accepted). The verification event
        is enqueued for Merkle batch anchoring, producing a qualified timestamp
        that proves the signature was valid at time of receipt.

        Use :meth:`get_verification` to retrieve the completed report.

        :param document: Raw document bytes.
        :param format: Signature format — "pades", "cades", or "xades".
        :param callback_url: Optional webhook URL called when anchoring completes.
        """
        import base64 as _b64
        body: dict[str, Any] = {
            "document_base64": _b64.b64encode(document).decode(),
            "format": format,
        }
        if callback_url is not None:
            body["callback_url"] = callback_url
        data = self._request("POST", "/v1/verify/signature/anchored", body)
        return _parse_verification_job(data)

    def get_verification(self, tracking_id: str) -> VerificationReport:
        """
        Retrieve a saved verification report by tracking ID.

        :param tracking_id: ID returned by :meth:`verify_signature` or
            :meth:`verify_and_anchor`.
        :raises NotFoundError: If the tracking ID is unknown.
        """
        data = self._request("GET", f"/v1/verify/{tracking_id}")
        return _parse_verification_report(data)

    def export_verification(self, tracking_id: str) -> bytes:
        """
        Download a portable verification proof bundle
        (``bundle_type="trustbeat.verification.proof"``).

        Returns the raw JSON bundle bytes — write them to a ``.json`` file for
        offline verification. Raises :exc:`NotFoundError` if the ID is unknown.

        :param tracking_id: ID returned by :meth:`verify_signature` or
            :meth:`verify_and_anchor`.
        :returns: Raw proof-bundle bytes.
        """
        raw = self._request_raw("GET", f"/v1/verify/{tracking_id}/export")
        return raw["body"]

    def validate_certificate(self, certificate: bytes) -> CertificateValidationResult:
        """
        Validate a standalone X.509 certificate against the EU Trusted List.

        Checks certificate chain, revocation status (OCSP/CRL), qualified
        certificate status, and QSCD flag.

        :param certificate: DER- or PEM-encoded X.509 certificate bytes.
        """
        import base64 as _b64
        body: dict[str, Any] = {
            "certificate_base64": _b64.b64encode(certificate).decode(),
        }
        data = self._request("POST", "/v1/validate/certificate", body)
        return _parse_cert_validation_result(data)

    # ── Audit Trail ───────────────────────────────────────────────────────────

    def submit_audit_event(
        self,
        trail_category: str,
        actor: str,
        action: str,
        ts: str,
        *,
        system: str | None = None,
        subsystem: str | None = None,
        resource: str | None = None,
        subresource: str | None = None,
        metadata: dict | None = None,
        **client_refs: str,
    ) -> str:
        """
        Submit a single audit event for tamper-evident Merkle anchoring.

        Returns the ``event_id`` (tracking ID) immediately (202 Accepted).
        The event will be anchored in the next batch cycle (~10 minutes).

        :param trail_category: Logical trail, e.g. ``"financial"`` or ``"access"``.
        :param actor: Who performed the action, e.g. ``"user:42"`` or ``"svc:payments"``.
        :param action: Machine-readable verb, e.g. ``"payment.approved"``.
        :param ts: ISO 8601 timestamp of when the event occurred.
        :param system: Source system identifier (optional).
        :param subsystem: Sub-component identifier (optional).
        :param resource: Primary resource URI/ID (optional).
        :param subresource: Secondary resource URI/ID (optional).
        :param metadata: Arbitrary JSON object stored alongside the event (max 8 KB).
        :param client_refs: Optional keyword args ``client_ref_1`` … ``client_ref_5``.
        :returns: ``event_id`` string.
        """
        body: dict[str, Any] = {
            "trail_category": trail_category,
            "actor": actor,
            "action": action,
            "ts": ts,
        }
        if system      is not None: body["system"]      = system
        if subsystem   is not None: body["subsystem"]   = subsystem
        if resource    is not None: body["resource"]    = resource
        if subresource is not None: body["subresource"] = subresource
        if metadata    is not None: body["metadata"]    = metadata
        for k in ("client_ref_1", "client_ref_2", "client_ref_3", "client_ref_4", "client_ref_5"):
            if client_refs.get(k) is not None:
                body[k] = client_refs[k]
        data = self._request("POST", "/v1/audit/events", body)
        return data["event_id"]

    def submit_audit_events(self, events: list[dict]) -> list[str]:
        """
        Submit up to 1,000 audit events in a single batch request.

        Each item in *events* must be a dict with the same keys accepted by
        :meth:`submit_audit_event`.

        :returns: List of ``event_id`` strings in submission order.
        """
        data = self._request("POST", "/v1/audit/events/batch", events)
        return data.get("event_ids", [])

    def get_audit_event_proof(self, event_id: str) -> "AuditEventProof | None":
        """
        Fetch the Merkle inclusion proof for an anchored audit event.

        Returns ``None`` if the event exists but has not yet been anchored
        (still pending the next batch cycle).  Raises :exc:`NotFoundError` if
        the *event_id* is unknown.

        :param event_id: ID returned by :meth:`submit_audit_event`.
        """
        from ._models import _parse_audit_event_proof
        from ._exceptions import NotFoundError
        try:
            res = self._request("GET", f"/v1/audit/events/{event_id}/proof")
            return _parse_audit_event_proof(res)
        except NotFoundError:
            raise
        except Exception:
            return None  # 202 pending response (non-JSON or status field)


    def verify_audit_event(self, proof: "AuditEventProof") -> bool:
        """
        Verify an audit event's Merkle inclusion proof locally.

        Pure Python — no network call. The audit counterpart of :meth:`verify`.

        Returns ``True`` if valid, ``False`` if the proof does not check out.

        Raises :exc:`IncompleteProofError` if the proof has no ``merkle_root``,
        which is what a server older than API 1.46 returns. That is "cannot
        check", not "invalid" — verify server-side, or re-fetch from an
        upgraded server.
        """
        from ._verify import verify_audit_event_proof
        return verify_audit_event_proof(proof)

    def list_audit_events(
        self,
        *,
        trail_category: str | None = None,
        actor: str | None = None,
        action: str | None = None,
        resource: str | None = None,
        system: str | None = None,
        from_ts: str | None = None,
        to_ts: str | None = None,
        page: int = 1,
        page_size: int = 25,
    ) -> list["AuditEvent"]:
        """
        Query audit events with optional filters.

        All filter parameters are optional; omit to retrieve all events.

        :param trail_category: Filter by trail category.
        :param actor: Filter by actor identifier.
        :param action: Filter by action verb.
        :param resource: Filter by resource identifier.
        :param system: Filter by source system.
        :param from_ts: ISO 8601 start timestamp (inclusive).
        :param to_ts: ISO 8601 end timestamp (inclusive).
        :param page: 1-based page number (default 1).
        :param page_size: Events per page, max 100 (default 25).
        :returns: List of :class:`AuditEvent` objects.
        """
        from ._models import _parse_audit_event
        params: list[str] = [f"page={page}", f"page_size={page_size}"]
        if trail_category: params.append(f"trail_category={trail_category}")
        if actor:          params.append(f"actor={actor}")
        if action:         params.append(f"action={action}")
        if resource:       params.append(f"resource={resource}")
        if system:         params.append(f"system={system}")
        if from_ts:        params.append(f"from={from_ts}")
        if to_ts:          params.append(f"to={to_ts}")
        data = self._request("GET", "/v1/audit/events?" + "&".join(params))
        return [_parse_audit_event(e) for e in data.get("events", [])]

    def export_audit_events(
        self,
        *,
        from_ts: str,
        to_ts: str,
        trail_category: str | None = None,
    ) -> bytes:
        """
        Export audit events as a court-admissible ZIP package and return the raw bytes.

        The ZIP contains ``events.jsonl``, a ``batches/<batch_id>/`` directory per
        anchor batch (Merkle root, RFC 3161 token, per-event inclusion proofs),
        ``checksums.txt``, verification scripts and a ``VERIFY.md`` offline guide.

        This call blocks until the export job completes (typically a few seconds
        for small ledgers, longer for large ones).

        :param from_ts: ISO 8601 start timestamp (**required**, inclusive).
        :param to_ts: ISO 8601 end timestamp (**required**, inclusive).
        :param trail_category: Restrict export to one trail category (optional).
        :returns: ZIP file bytes.
        :raises ValueError: if *from_ts* or *to_ts* is empty.
        """
        import time as _time
        if not from_ts or not to_ts:
            raise ValueError("export_audit_events requires both from_ts and to_ts")
        body: dict[str, Any] = {"from": from_ts, "to": to_ts}
        if trail_category: body["trail_category"] = trail_category
        data = self._request("POST", "/v1/audit/export", body)
        job_id = data["job_id"]
        deadline = _time.monotonic() + 300.0
        while True:
            raw = self._request_raw("GET", f"/v1/audit/export/{job_id}")
            if raw["content_type"].startswith("application/zip"):
                return raw["body"]
            status = raw.get("json", {}).get("status", "")
            if status == "failed":
                raise TrustBeatError(raw.get("json", {}).get("error", "Export failed"))
            if _time.monotonic() > deadline:
                raise TimeoutError(f"Audit export job {job_id} did not complete within 300 s.")
            _time.sleep(3)

    # ── Tamper-Evident Logs (NIS2) ──────────────────────────────────────────────

    def anchor_log(
        self,
        log_hash: str,
        metadata: "LogMetadata",
        *,
        label: str | None = None,
    ) -> "LogAnchorJob":
        """
        Submit a log hash for NIS2 Article 21 tamper-evident anchoring.

        Returns immediately (202 Accepted) with a tracking ID; the log is anchored
        in the next batch cycle (~10 minutes). The server binds *metadata* into the
        Merkle leaf via ``combined_hash = SHA-256(log_hash_bytes || UTF-8(JCS(metadata)))``,
        so the proof covers both the log content and its context.

        :param log_hash: SHA-256 hex digest of the log content (64 hex chars).
        :param metadata: :class:`LogMetadata` describing the log source and identity.
        :param label: Optional free-text label for cross-referencing your own IDs.
        :returns: :class:`LogAnchorJob`.
        """
        from ._models import _log_metadata_to_dict, _parse_log_anchor_job
        body: dict[str, Any] = {"log_hash": log_hash, "metadata": _log_metadata_to_dict(metadata)}
        if label is not None:
            body["label"] = label
        data = self._request("POST", "/v1/logs/anchor", body)
        return _parse_log_anchor_job(data)

    def get_log_proof(self, tracking_id: str) -> "LogProof | None":
        """
        Fetch the verification result for a previously submitted log anchor.

        Returns ``None`` if the log is still pending (not yet anchored) — i.e. the
        endpoint reports ``verification_status="PENDING"``. Raises
        :exc:`NotFoundError` if the tracking ID is unknown.

        :param tracking_id: ID returned by :meth:`anchor_log`.
        """
        from ._models import _parse_log_proof
        data = self._request("GET", f"/v1/logs/verify/{tracking_id}")
        # Before anchoring the endpoint returns 200 with verification_status
        # "PENDING" and no proof — treat that as "not ready yet" so callers poll.
        if data.get("verification_status") == "PENDING":
            return None
        return _parse_log_proof(data)

    def get_log_status(self, tracking_id: str) -> "LogStatus":
        """
        Get the lightweight status of a log anchor submission.

        Returns ``{id, status, submitted_at, anchored_at}`` without the full proof —
        useful for cheap polling. Raises :exc:`NotFoundError` if the ID is unknown.

        :param tracking_id: ID returned by :meth:`anchor_log`.
        """
        from ._models import _parse_log_status
        data = self._request("GET", f"/v1/logs/{tracking_id}/status")
        return _parse_log_status(data)

    def list_logs(
        self,
        *,
        status: str | None = None,
        from_ts: str | None = None,
        to_ts: str | None = None,
    ) -> list["LogAnchorListItem"]:
        """
        List recent log anchor submissions for the authenticated account.

        :param status: Filter by ``"pending"`` or ``"anchored"`` (optional).
        :param from_ts: ISO 8601 lower bound on ``submitted_at`` (optional).
        :param to_ts: ISO 8601 upper bound on ``submitted_at`` (optional).
        :returns: List of :class:`LogAnchorListItem`.
        """
        from ._models import _parse_log_anchor_list_item
        params: list[str] = []
        if status:  params.append(f"status={status}")
        if from_ts: params.append(f"from={from_ts}")
        if to_ts:   params.append(f"to={to_ts}")
        path = "/v1/logs" + ("?" + "&".join(params) if params else "")
        data = self._request("GET", path)
        return [_parse_log_anchor_list_item(x) for x in data.get("logs", [])]

    def export_log(self, tracking_id: str) -> bytes:
        """
        Download a portable NIS2 log proof bundle (``bundle_type="trustbeat.log.proof"``).

        Returns the raw JSON bundle bytes — write them to a ``.json`` file for offline
        verification. Raises :exc:`NotFoundError` if the ID is unknown or not anchored.

        :param tracking_id: ID returned by :meth:`anchor_log`.
        :returns: Raw proof-bundle bytes.
        """
        raw = self._request_raw("GET", f"/v1/logs/{tracking_id}/export")
        return raw["body"]

    def anchor_log_wait(
        self,
        tracking_id: str,
        *,
        timeout_secs: float = 660.0,
        poll_interval_secs: float = 15.0,
    ) -> "LogProof":
        """
        Poll :meth:`get_log_proof` until the log is anchored, then return the proof.

        :param tracking_id: ID returned by :meth:`anchor_log`.
        :param timeout_secs: Max seconds to wait (default 660 = 11 min).
        :param poll_interval_secs: Seconds between polls (default 15).
        :raises TimeoutError: if the proof is not ready within *timeout_secs*.
        """
        import time as _time
        deadline = _time.monotonic() + timeout_secs
        while True:
            proof = self.get_log_proof(tracking_id)
            if proof is not None:
                return proof
            if _time.monotonic() > deadline:
                raise TimeoutError(f"Log {tracking_id} not anchored within {timeout_secs:.0f} s.")
            _time.sleep(poll_interval_secs)

    # ── Webhooks ───────────────────────────────────────────────────────────────

    @staticmethod
    def verify_webhook_signature(
        payload: bytes | str,
        signature_header: str,
        secret: str,
        *,
        tolerance_secs: int = 300,
    ) -> bool:
        """
        Verify the ``X-TrustBeat-Signature`` header of a webhook delivery.

        Pass the **raw request body** exactly as received. Returns ``True`` if
        the signature is valid and the timestamp is within *tolerance_secs*.
        See :func:`trustbeat.verify_webhook_signature` for details.
        """
        from ._webhook import verify_webhook_signature as _verify
        return _verify(
            payload, signature_header, secret, tolerance_secs=tolerance_secs
        )

    # ── Signature Preservation ──

    def preserve_signatures(
        self,
        submission: str | bytes | dict,
        *,
        client_ref: str | None = None,
    ) -> SignaturePreservationRecord:
        """
        Preserve the signatures of a signed file.

        ``submission`` is the JSON that ``trustbeat-signature extract <file>`` writes — as text, bytes
        or an already parsed ``dict``. It holds the signatures and the digests binding them to the file;
        the signed file itself never reaches TrustBeat, and this SDK does not read signed files.
        Counts as one preserved file of the account's Signature Preservation plan; without a plan it
        is a ``QuotaError`` (402, ``SUBSCRIPTION_REQUIRED``).

        :param client_ref: Your own reference for the record (at most 256 characters).
        :raises TrustBeatError: ``INVALID_SUBMISSION`` (HTTP 400) when the submission does not add up.
        :raises QuotaError: Free plan quota reached.
        """
        body = _submission(submission)
        path = "/v1/signature-preservation"
        if client_ref is not None:
            path += "?client_ref=" + urllib.parse.quote(client_ref, safe="")
        return _parse_signature_preservation_record(self._request("POST", path, body))

    def get_signature_preservation(self, record_id: str) -> SignaturePreservationRecord:
        """
        One preserved signed file, with its signatures and their EU DSS findings.

        :raises NotFoundError: Unknown on this account.
        """
        data = self._request("GET", f"/v1/signature-preservation/{urllib.parse.quote(record_id, safe='')}")
        return _parse_signature_preservation_record(data)

    def list_signature_preservations(self, *, limit: int | None = None) -> list[SignaturePreservationRecord]:
        """The account's preserved signed files, newest first (without their signatures)."""
        path = "/v1/signature-preservation" + (f"?limit={int(limit)}" if limit is not None else "")
        return [_parse_signature_preservation_record(r) for r in self._request("GET", path).get("records", [])]

    def download_signature_preservation_package(self, record_id: str) -> bytes:
        """
        The record's package (ZIP) for verification without TrustBeat: the Preservation Evidence Object,
        signatures, validation data, trusted lists and — once made — the RFC 4998 evidence record.
        Keep it next to the original file; ``trustbeat-signature verify <file> --package <zip>`` checks
        both offline.
        """
        raw = self._request_raw("GET", f"/v1/signature-preservation/{urllib.parse.quote(record_id, safe='')}/package")
        return raw["body"]

    def delete_signature_preservation(self, record_id: str, *, confirm: str) -> SignaturePreservationDeletion:
        """
        Delete a record before the end of its preservation period. **Final**: the Preservation Evidence
        Object, the signatures and the record are removed and its evidence record is no longer served;
        download the package first if you may need it. The account's email address is notified.

        :param confirm: The record id again — a guard against deleting the wrong record.
        :raises TrustBeatError: ``CONFIRMATION_REQUIRED`` (HTTP 400) when ``confirm`` differs from ``record_id``.
        :raises NotFoundError: Unknown on this account, or already deleted.
        """
        q = urllib.parse.quote
        data = self._request(
            "DELETE", f"/v1/signature-preservation/{q(record_id, safe='')}?confirm={q(confirm, safe='')}")
        return _parse_signature_preservation_deletion(data)

    def verify_signature_preservation(
        self, record_id: str, submission: str | bytes | dict,
    ) -> SignaturePreservationReport:
        """
        Verify a signed file presented now against its preservation record: the eight-step report.

        ``submission`` is ``trustbeat-signature extract`` of the file presented now. A file that does not
        match gives a report with failed steps, not an exception. Does not count against the quota.
        """
        data = self._request("POST", self._verify_path(record_id), _submission(submission))
        return _parse_signature_preservation_report(data)

    def verify_signature_preservation_pdf(self, record_id: str, submission: str | bytes | dict) -> bytes:
        """The same report as :meth:`verify_signature_preservation`, as a PDF document."""
        raw = self._request_raw("POST", self._verify_path(record_id) + "?format=pdf", _submission(submission))
        return raw["body"]

    @staticmethod
    def _verify_path(record_id: str) -> str:
        return f"/v1/signature-preservation/{urllib.parse.quote(record_id, safe='')}/verify"

    # ── EU Digital Identity Verification (EUDI Wallet) ──

    def create_identity_session(
        self,
        cred_types: list[str],
        *,
        claims: list[str] | None = None,
        redirect_uri: str | None = None,
        response_mode: str | None = None,
        transaction_data: list[dict] | None = None,
    ) -> IdentitySession:
        """
        Start an OpenID4VP 1.0 session asking the user's EU Digital Identity Wallet for a credential.

        :param cred_types: ``SD_JWT_VC`` (EUDI PID as SD-JWT VC), ``PID_MDOC`` (PID as ISO mdoc),
            ``MDL_CBOR`` (mobile driving licence), ``JWT_VC``. With several, the wallet presents any one.
        :param claims: Claim names to request instead of the default set; every one must be presented.
        :param redirect_uri: Same-device flow (recommended): your https page the wallet returns the user
            to, with ``#response_code=…`` appended. The result is then only released with that code —
            pass it to :meth:`get_identity_session`.
        :param response_mode: ``DIRECT_POST_JWT`` (default, encrypted, HAIP) or ``DIRECT_POST``.
        :param transaction_data: OpenID4VP transaction data the wallet signs into the presentation.
        :raises TrustBeatError: ``invalid_request`` (HTTP 400) for an unknown type or claim name.
        """
        if not cred_types:
            raise ValueError("cred_types must name at least one credential type")
        body: dict[str, Any] = {"cred_types": list(cred_types)}
        if claims is not None:
            body["claims"] = list(claims)
        if redirect_uri is not None:
            body["redirect_uri"] = redirect_uri
        if response_mode is not None:
            body["response_mode"] = response_mode
        if transaction_data is not None:
            body["transaction_data"] = list(transaction_data)
        return _parse_identity_session(self._request("POST", "/v1/identity/sessions", body))

    def get_identity_session(self, session_id: str, *, response_code: str | None = None) -> IdentitySessionResult:
        """
        The current state of an identity session, with the verified claims once it is completed.

        :param response_code: For a session created with ``redirect_uri``: the ``response_code`` from the
            fragment of the redirect. Without it a completed same-device session raises
            :exc:`TrustBeatError` with ``error_code == "response_code_required"`` (HTTP 403).
        :raises NotFoundError: Unknown session.
        """
        path = f"/v1/identity/sessions/{urllib.parse.quote(session_id, safe='')}"
        if response_code is not None:
            path += "?response_code=" + urllib.parse.quote(response_code, safe="")
        return _parse_identity_session_result(self._request("GET", path))

    def identity_session_wait(
        self,
        session_id: str,
        *,
        response_code: str | None = None,
        timeout: float = 330.0,
        poll_interval: float = 2.0,
    ) -> IdentitySessionResult:
        """
        Poll until the session is no longer ``PENDING``, then return it — completed, failed or expired.

        Meant for the cross-device (QR) flow; a session ends by itself after 5 minutes, which the
        default ``timeout`` covers. Check :attr:`IdentitySessionResult.verified` on the result.
        For same-device sessions, read the result on your ``redirect_uri`` page with the
        ``response_code`` instead.

        :raises TimeoutError: Still pending after ``timeout`` seconds.
        """
        deadline = time.monotonic() + timeout
        while True:
            result = self.get_identity_session(session_id, response_code=response_code)
            if result.finished:
                return result
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                raise TimeoutError(f"Identity session {session_id!r} still pending after {timeout}s.")
            time.sleep(min(poll_interval, remaining))

    # ── Internal HTTP ──────────────────────────────────────────────────────────

    def _urlopen(self, req: urllib.request.Request):
        """``urlopen``, retrying HTTP 429 up to ``max_retries`` times; any other error propagates."""
        attempt = 0
        while True:
            try:
                return urllib.request.urlopen(req, timeout=self._timeout)
            except urllib.error.HTTPError as exc:
                if exc.code != 429 or attempt >= self._max_retries:
                    raise
                wait = _retry_after_secs(exc)
                if wait is None:
                    wait = float(2 ** attempt)
                if wait > _MAX_RETRY_WAIT_SECS:
                    raise
                exc.close()
                time.sleep(wait)
                attempt += 1

    def _request_raw(self, method: str, path: str, body: dict | None = None) -> dict:
        """Like _request but returns raw bytes + content-type for binary responses."""
        url = f"{self._base_url}{path}"
        headers = {
            "Authorization": f"Bearer {self._api_key}",
            "User-Agent": f"trustbeat-python/{_SDK_VERSION}",
        }
        if body is not None:
            headers["Content-Type"] = "application/json"
        req = urllib.request.Request(
            url,
            data=json.dumps(body).encode() if body is not None else None,
            method=method,
            headers=headers,
        )
        try:
            with self._urlopen(req) as resp:
                ct = resp.headers.get("Content-Type", "")
                body_bytes = resp.read()
                if ct.startswith("application/zip") or ct.startswith("application/pdf"):
                    return {"content_type": ct, "body": body_bytes}
                return {"content_type": ct, "body": body_bytes, "json": json.loads(body_bytes.decode())}
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")
            try:
                err = json.loads(raw).get("error", {})
            except Exception:
                err = {}
            msg = err.get("message", f"HTTP {exc.code}")
            req_id = err.get("request_id")
            code = err.get("code", "")
            raise TrustBeatError(msg, status=exc.code, request_id=req_id, error_code=code) from exc

    def _request(self, method: str, path: str, body: dict | list | None = None) -> dict:
        url = f"{self._base_url}{path}"
        data = json.dumps(body).encode() if body is not None else None
        req = urllib.request.Request(
            url,
            data=data,
            method=method,
            headers={
                "Authorization": f"Bearer {self._api_key}",
                "Content-Type": "application/json",
                "Accept": "application/json",
                "User-Agent": f"trustbeat-python/{_SDK_VERSION}",
            },
        )
        try:
            with self._urlopen(req) as resp:
                return json.loads(resp.read().decode())
        except urllib.error.HTTPError as exc:
            raw = exc.read().decode(errors="replace")
            try:
                err = json.loads(raw).get("error", {})
            except Exception:
                err = {}
            msg = err.get("message", f"HTTP {exc.code}")
            req_id = err.get("request_id")
            code = err.get("code", "")
            if exc.code == 401:
                raise AuthError(msg, status=401, request_id=req_id, error_code=code) from exc
            if exc.code == 404:
                raise NotFoundError(msg, status=404, request_id=req_id, error_code=code) from exc
            if exc.code == 429:
                raise RateLimitError(
                    msg, status=429, request_id=req_id, error_code=code, retry_after=_retry_after_secs(exc),
                ) from exc
            if exc.code == 402 or code == "QUOTA_EXCEEDED":
                raise QuotaError(msg, status=exc.code, request_id=req_id, error_code=code) from exc
            raise TrustBeatError(msg, status=exc.code, request_id=req_id, error_code=code) from exc


def _submission(submission: str | bytes | dict) -> dict:
    """The extractor's submission JSON as a dict; text and bytes are parsed, nothing else is changed."""
    if isinstance(submission, dict):
        return submission
    if isinstance(submission, bytes):
        submission = submission.decode("utf-8")
    parsed = json.loads(submission)
    if not isinstance(parsed, dict):
        raise ValueError("a submission is a JSON object, as written by `trustbeat-signature extract`")
    return parsed

