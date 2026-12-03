"""EU Digital Identity Verification: session creation, polling and the wait helper."""

from __future__ import annotations

import json
import unittest
import urllib.error
from io import BytesIO
from unittest.mock import MagicMock, patch

from trustbeat import IdentitySession, IdentitySessionResult, NotFoundError, TrustBeat, TrustBeatError

CREATED = {
    "session_id": "01SES", "state": "PENDING", "expires_at": "2026-11-28T10:05:00Z",
    "qr_code_payload": "openid4vp://?client_id=x509_hash%3Aabc&request_uri=https%3A%2F%2Fapi.trustbeat.eu%2Frequest%2F01SES",
    "client_id": "x509_hash:abc", "request_uri": "https://api.trustbeat.eu/request/01SES",
    "response_mode": "DIRECT_POST_JWT",
}
PENDING = {"session_id": "01SES", "state": "PENDING"}
COMPLETED = {"session_id": "01SES", "state": "COMPLETED", "result": {
    "status": "SUCCESS",
    "claims": {"given_name": "Erika", "address": {"locality": "Berlin"}, "nationalities": ["DE"]}}}
FAILED = {"session_id": "01SES", "state": "FAILED", "result": {"status": "FAILURE", "reason": "UNTRUSTED_ISSUER"}}


def _response(payload):
    mock = MagicMock()
    mock.__enter__ = MagicMock(return_value=mock)
    mock.__exit__ = MagicMock(return_value=False)
    mock.read.return_value = json.dumps(payload).encode()
    mock.headers = {"Content-Type": "application/json"}
    return mock


def _http_error(status, body):
    return urllib.error.HTTPError(url="http://test", code=status, msg="err", hdrs=None,
                                  fp=BytesIO(json.dumps(body).encode()))


class IdentityTest(unittest.TestCase):

    def setUp(self):
        self.tb = TrustBeat(api_key="tb_live_test")

    @patch("urllib.request.urlopen")
    def test_create_sends_only_given_fields(self, urlopen):
        urlopen.return_value = _response(CREATED)
        s = self.tb.create_identity_session(["SD_JWT_VC", "PID_MDOC"])
        req = urlopen.call_args[0][0]
        self.assertEqual(req.get_method(), "POST")
        self.assertTrue(req.full_url.endswith("/v1/identity/sessions"))
        self.assertEqual(json.loads(req.data), {"cred_types": ["SD_JWT_VC", "PID_MDOC"]})
        self.assertIsInstance(s, IdentitySession)
        self.assertEqual((s.id, s.state, s.client_id, s.response_mode), ("01SES", "PENDING", "x509_hash:abc", "DIRECT_POST_JWT"))
        self.assertTrue(s.qr_code_payload.startswith("openid4vp://"))

    @patch("urllib.request.urlopen")
    def test_create_with_every_option(self, urlopen):
        urlopen.return_value = _response(CREATED)
        self.tb.create_identity_session(
            ["SD_JWT_VC"], claims=["given_name", "birthdate"], redirect_uri="https://shop.example/done",
            response_mode="DIRECT_POST", transaction_data=[{"type": "payment"}])
        self.assertEqual(json.loads(urlopen.call_args[0][0].data), {
            "cred_types": ["SD_JWT_VC"], "claims": ["given_name", "birthdate"],
            "redirect_uri": "https://shop.example/done", "response_mode": "DIRECT_POST",
            "transaction_data": [{"type": "payment"}]})

    def test_create_needs_a_credential_type(self):
        with self.assertRaises(ValueError):
            self.tb.create_identity_session([])

    @patch("urllib.request.urlopen")
    def test_create_invalid_request_raises_with_the_code(self, urlopen):
        urlopen.side_effect = _http_error(400, {"error": {"code": "invalid_request", "message": "unknown claim"}})
        with self.assertRaises(TrustBeatError) as cm:
            self.tb.create_identity_session(["SD_JWT_VC"], claims=["no-such"])
        self.assertEqual((cm.exception.status, cm.exception.error_code), (400, "invalid_request"))

    @patch("urllib.request.urlopen")
    def test_completed_session_has_typed_claims(self, urlopen):
        urlopen.return_value = _response(COMPLETED)
        r = self.tb.get_identity_session("01SES")
        self.assertIsInstance(r, IdentitySessionResult)
        self.assertTrue(r.verified and r.finished)
        self.assertEqual(r.claims["address"], {"locality": "Berlin"})
        self.assertEqual(r.claims["nationalities"], ["DE"])
        self.assertIsNone(r.reason)

    @patch("urllib.request.urlopen")
    def test_failed_session_has_a_reason(self, urlopen):
        urlopen.return_value = _response(FAILED)
        r = self.tb.get_identity_session("01SES")
        self.assertFalse(r.verified)
        self.assertTrue(r.finished)
        self.assertEqual((r.status, r.reason, r.claims), ("FAILURE", "UNTRUSTED_ISSUER", None))

    @patch("urllib.request.urlopen")
    def test_pending_session_is_not_finished(self, urlopen):
        urlopen.return_value = _response(PENDING)
        r = self.tb.get_identity_session("01SES")
        self.assertFalse(r.finished or r.verified)
        self.assertIsNone(r.status)

    @patch("urllib.request.urlopen")
    def test_response_code_is_passed_url_encoded(self, urlopen):
        urlopen.return_value = _response(COMPLETED)
        self.tb.get_identity_session("01 SES", response_code="a+b/c")
        self.assertTrue(urlopen.call_args[0][0].full_url.endswith(
            "/v1/identity/sessions/01%20SES?response_code=a%2Bb%2Fc"))

    @patch("urllib.request.urlopen")
    def test_same_device_without_code_raises_response_code_required(self, urlopen):
        urlopen.side_effect = _http_error(403, {"error": {"code": "response_code_required", "message": "pass it"}})
        with self.assertRaises(TrustBeatError) as cm:
            self.tb.get_identity_session("01SES")
        self.assertEqual((cm.exception.status, cm.exception.error_code), (403, "response_code_required"))

    @patch("urllib.request.urlopen")
    def test_unknown_session_raises_not_found(self, urlopen):
        urlopen.side_effect = _http_error(404, {})
        with self.assertRaises(NotFoundError):
            self.tb.get_identity_session("nope")

    @patch("time.sleep")
    @patch("urllib.request.urlopen")
    def test_wait_polls_until_finished(self, urlopen, sleep):
        urlopen.side_effect = [_response(PENDING), _response(PENDING), _response(COMPLETED)]
        r = self.tb.identity_session_wait("01SES", poll_interval=1.5)
        self.assertTrue(r.verified)
        self.assertEqual(urlopen.call_count, 3)
        self.assertEqual([c.args[0] for c in sleep.call_args_list], [1.5, 1.5])

    @patch("time.sleep")
    @patch("urllib.request.urlopen")
    def test_wait_returns_expired_sessions(self, urlopen, sleep):
        urlopen.return_value = _response({"session_id": "01SES", "state": "EXPIRED"})
        r = self.tb.identity_session_wait("01SES")
        self.assertEqual(r.state, "EXPIRED")
        self.assertFalse(r.verified)
        sleep.assert_not_called()

    @patch("time.sleep")
    @patch("time.monotonic")
    @patch("urllib.request.urlopen")
    def test_wait_times_out(self, urlopen, monotonic, sleep):
        urlopen.return_value = _response(PENDING)
        monotonic.side_effect = [0.0, 5.0, 11.0]
        with self.assertRaises(TimeoutError):
            self.tb.identity_session_wait("01SES", timeout=10.0, poll_interval=5.0)


if __name__ == "__main__":
    unittest.main()
