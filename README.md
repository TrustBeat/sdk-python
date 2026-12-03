# TrustBeat Python SDK

Qualified electronic timestamps and Merkle anchoring — eIDAS-compliant, over a simple API.

Part of **[TrustBeat](https://trustbeat.eu)** — digital trust infrastructure for the EU.
All SDKs (Python, TypeScript, Java, C#, Go): **[trustbeat.eu/en/sdks](https://trustbeat.eu/en/sdks)**.

## Install

```bash
pip install trustbeat
```

## Quickstart

```python
from trustbeat import TrustBeat

tb = TrustBeat(api_key="tb_live_...")

# Anchor a file (SHA-256 computed locally, file never leaves your machine).
# anchor_file_wait() blocks until the proof is ready (next batch, up to 11 min).
proof = tb.anchor_file_wait("contract.pdf")
print(proof.id)           # tracking ID
print(proof.anchored_at)  # ISO 8601 timestamp
print(proof.merkle_root)  # Merkle root of the batch

# Verify locally — no network call
assert tb.verify(proof)

# Or anchor a raw SHA-256 hash without blocking, then wait for the proof.
job = tb.anchor("e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855")
print(job.id)                   # tracking ID, returned immediately (202)
proof = tb.anchor_wait(job.id)  # blocks up to 11 min

```

## Tamper-Evident Logs (NIS2)

Anchor a log hash together with canonical metadata for NIS2 Article 21 audit trails.
The server seals your metadata into the Merkle leaf, so the proof covers both the log
content and its context.

```python
import hashlib
from trustbeat import TrustBeat, LogMetadata, LogSource, LogSourceIdentity, LogTimeEnvelope

tb = TrustBeat(api_key="tb_live_...")

# Hash the log yourself — content never leaves your machine.
with open("app.log", "rb") as f:
    log_hash = hashlib.sha256(f.read()).hexdigest()

job = tb.anchor_log(
    log_hash,
    LogMetadata(
        log_source=LogSource(uri="/var/log/app.log", name="Application log"),
        source_identity=LogSourceIdentity(hostname="web-01", service_name="payments"),
        time_envelope=LogTimeEnvelope(start_at="2026-04-15T00:00:00Z",
                                      end_at="2026-04-15T23:59:59Z"),
    ),
    label="incident-2026-05",
)
print(job.id, job.combined_hash)

# Wait for the qualified anchor (next batch, up to 11 min), then verify locally.
proof = tb.anchor_log_wait(job.id)
assert proof.verification_status == "VERIFIED"
assert tb.verify(proof.proof)
```

## Signature Preservation

Preserves the electronic signatures of a signed file (PAdES, XAdES, CAdES, ASiC-E, ASiC-S) for 30
years. **The signed file never reaches TrustBeat, and this SDK does not read it:** the
`trustbeat-signature` extractor reads it on your machine and writes a submission JSON (the signatures and the digests that
bind them to the file), which the SDK sends unchanged.

```bash
trustbeat-signature extract contract.pdf --out contract.submission.json
```

```python
submission = open("contract.submission.json").read()

rec = tb.preserve_signatures(submission, client_ref="contract-17")   # one preserved file of your Signature Preservation plan
rec = tb.get_signature_preservation(rec.id)       # status: pending -> anchored -> preserved
recs = tb.list_signature_preservations(limit=50)

package = tb.download_signature_preservation_package(rec.id)   # ZIP for offline verification
open("package.zip", "wb").write(package)

# Years later: the file presented now, extracted again
report = tb.verify_signature_preservation(rec.id, open("now.submission.json").read())
print(report.result, [(s.step, s.name, s.result) for s in report.steps])
pdf = tb.verify_signature_preservation_pdf(rec.id, open("now.submission.json").read())

# Delete a record — final; the id is repeated as a guard, and the account is emailed
tb.delete_signature_preservation(rec.id, confirm=rec.id)
```

Verifying later works with the original file only: `trustbeat-signature extract` it again and pass that
submission. A file that does not match is a report with failed steps, not an error. Offline, without
TrustBeat: `trustbeat-signature verify contract.pdf --package package.zip`.

Preserving needs a Signature Preservation subscription (Starter €19 / month for 100 files, Business €299 /
month for 2,000; no free trial). Without one the call fails with HTTP 402 — `QuotaError`, whose message
says `SUBSCRIPTION_REQUIRED` and gives the billing link. Over the monthly allowance the file is still preserved
and billed per file. It does not use Document Anchoring quota, and reading, downloading, verifying and
deleting records never need a plan.

## EU Digital Identity (EUDI Wallet)

Ask the user's EU Digital Identity Wallet for a credential (OpenID4VP 1.0, HAIP): TrustBeat runs the
protocol and checks signature, issuer trust and revocation, and you get verified claims or a failure reason.

> **Pilot.** TrustBeat signs its requests with a development certificate until it holds an EUDI
> relying-party access certificate, so production wallets do not accept them yet. Use it with the EU
> reference wallet and test credentials.

```python
# Cross-device: show the link as a QR code, then wait for the wallet (sessions last 5 minutes).
session = tb.create_identity_session(["SD_JWT_VC"], claims=["given_name", "family_name", "birthdate"])
show_qr(session.qr_code_payload)
result = tb.identity_session_wait(session.id)
if result.verified:
    print(result.claims["given_name"])
else:
    print(result.state, result.reason)   # e.g. FAILED WALLET_ERROR (the user declined)

# Same-device (recommended): open the link on the phone; the wallet returns the user to your page
# with #response_code=… — pass it to read the result.
session = tb.create_identity_session(["SD_JWT_VC"], redirect_uri="https://shop.example/identity/done")
result = tb.get_identity_session(session.id, response_code=code_from_redirect)
```

Credential types: `SD_JWT_VC` (EUDI PID as SD-JWT VC), `PID_MDOC` (PID as ISO mdoc), `MDL_CBOR`
(mobile driving licence), `JWT_VC`. Claims are typed: `address` is an object, `nationalities` a list.
A completed same-device session read without its response code is an error with code
`response_code_required` (HTTP 403).

## Webhooks

If your account has a webhook secret configured, every delivery is signed with
an `X-TrustBeat-Signature` header. Verify it with the raw request body —
before any JSON parsing:

```python
from trustbeat import verify_webhook_signature

# e.g. in a Flask/FastAPI handler; body must be the raw bytes as received
if not verify_webhook_signature(raw_body, signature_header, webhook_secret):
    raise ValueError("Invalid webhook signature")
```

Also available as `TrustBeat.verify_webhook_signature(...)`. Rejects replays
older than 5 minutes by default (`tolerance_secs` to override).

Portable proof bundles for offline verification: `export_ai_decision(id)`,
`export_verification(id)`, `export_log(id)` — each returns raw JSON bundle bytes.

## Batches and rate limits

A batch carries up to **1,000** hashes and is all-or-nothing: if the call fails, none of them
was queued. (API servers deployed before 26 Sep 2026 accept at most 100.)

Anchoring is rate-limited per account (see your plan). A rate-limited request (HTTP 429) is
**retried automatically**, waiting the `Retry-After` the server sends — twice by default.
Retrying is always safe: a refused submission was never queued. When the retries run out you
get the rate-limit error, carrying the wait the server asked for.

```python
from trustbeat import TrustBeat, RateLimitError

tb = TrustBeat(api_key="tb_live_...", max_retries=2)   # 0 turns retrying off

try:
    submission = tb.anchor_batch(hashes)               # up to 1,000
except RateLimitError as e:
    print(f"still limited; server asked to wait {e.retry_after} s")
```

## Requirements

- Python 3.9+
- Zero runtime dependencies (stdlib only)

## Documentation

Full API reference and guides at [api.trustbeat.eu/docs](https://api.trustbeat.eu/docs)

## License

MIT — see [LICENSE](LICENSE)


### Merkle algorithm

Every proof declares how it must be folded, in `proof.merkle_algorithm`:

| Value | Construction |
|---|---|
| `trustbeat-legacy-sha256` | leaf = your hash, parent = `SHA-256(left \|\| right)` |
| `rfc6962-sha256` | leaf = `SHA-256(0x00 \|\| hash)`, parent = `SHA-256(0x01 \|\| left \|\| right)` |

`verify()` dispatches on it for you. A proof with no label was issued before the
field existed and is legacy. If a proof declares an algorithm this SDK version
does not implement, `verify()` raises `UnsupportedAlgorithmError` rather than
returning `False` — "cannot check" is not "invalid".

```python
from trustbeat import UnsupportedAlgorithmError

try:
    ok = tb.verify(proof)
except UnsupportedAlgorithmError:
    # This SDK is older than the proof. Upgrade, or check it server-side.
    raise
```

### Audit event proofs

`verify_audit_event()` folds an audit event proof the same way:

```python
from trustbeat import IncompleteProofError

proof = tb.get_audit_event_proof(event_id)
try:
    assert tb.verify_audit_event(proof)
except IncompleteProofError:
    # The server predates API 1.46 and sent no merkle_root, so there is nothing
    # to fold against. The proof is not invalid — verify it server-side instead.
    pass
```

Treating that exception as a failed proof would be wrong: it means "cannot
check", not "tampered".
