import contextlib
import dataclasses
import io
import json
import os
import tempfile
import unittest
from visa_tap_agent_attestor import (
    MerchantIntentAttestation,
    NonceReplayError,
    SignatureVerificationError,
    TapAttestationError,
    TapKeyRecord,
    TapRequestSigner,
    TapRequestVerifier,
)
from visa_tap_agent_attestor.cli import main


class _Clock:
    def __init__(self, t: float = 1000.0) -> None:
        self.t = t

    def __call__(self) -> float:
        return self.t


class TestVisaTapAgentAttestor(unittest.TestCase):
    def _setup(self):
        clk = _Clock(1000.0)
        key = TapKeyRecord("k-1", "agent-1", "super-secret")
        signer = TapRequestSigner(key, now_fn=clk)
        verifier = TapRequestVerifier({"k-1": key}, now_fn=clk)
        att = MerchantIntentAttestation("agent-1", "shop.example", "checkout", 10000, "USD", 1000.0, 1300.0)
        return clk, signer, verifier, att

    def test_signs_and_verifies_valid_tap_request(self):
        _, signer, verifier, att = self._setup()
        signed = signer.sign_request("POST", "shop.example", "/checkout", b'{"ok":true}', attestation=att, tag="agent-payer-auth")
        res = verifier.verify_request(signed, expected_authority="shop.example", required_action="checkout", amount_minor=5000, currency="USD")
        self.assertTrue(res.verified)
        self.assertEqual(res.tag, "agent-payer-auth")

    def test_blocks_body_tampering_and_signature_forgery(self):
        _, signer, verifier, att = self._setup()
        signed = signer.sign_request("POST", "shop.example", "/checkout", b'{"amt":5000}', attestation=att)
        tampered = dataclasses.replace(signed, body=b'{"amt":9999}')
        with self.assertRaises(SignatureVerificationError):
            verifier.verify_request(tampered, expected_authority="shop.example")

        bad_sig = dict(signed.headers)
        bad_sig["signature"] = "sig1=:AAAA:"
        with self.assertRaises(SignatureVerificationError):
            verifier.verify_request(dataclasses.replace(signed, headers=bad_sig), expected_authority="shop.example")

    def test_blocks_nonce_replay(self):
        _, signer, verifier, att = self._setup()
        signed = signer.sign_request("POST", "shop.example", "/checkout", b"{}", attestation=att, nonce="fixed-nonce-1")
        verifier.verify_request(signed, expected_authority="shop.example")
        with self.assertRaises(NonceReplayError):
            verifier.verify_request(signed, expected_authority="shop.example")

    def test_blocks_expired_signature_and_intent_over_cap(self):
        clk, signer, verifier, att = self._setup()
        signed = signer.sign_request("POST", "shop.example", "/checkout", b"{}", attestation=att, ttl_seconds=30)
        with self.assertRaises(TapAttestationError):
            verifier.verify_request(signed, expected_authority="shop.example", amount_minor=99999)

        clk.t = 1200.0
        with self.assertRaises(SignatureVerificationError):
            verifier.verify_request(signed, expected_authority="shop.example")

    def test_blocks_wrong_merchant_domain_or_action(self):
        _, signer, verifier, att = self._setup()
        signed = signer.sign_request("POST", "shop.example", "/checkout", b"{}", attestation=att)
        with self.assertRaises(SignatureVerificationError):
            verifier.verify_request(signed, expected_authority="other.example")
        with self.assertRaises(TapAttestationError):
            verifier.verify_request(signed, expected_authority="shop.example", required_action="refund")

    def test_cli_demo_and_body_file(self):
        buf = io.StringIO()
        with contextlib.redirect_stdout(buf):
            rc = main([])
        self.assertEqual(rc, 0)
        out = json.loads(buf.getvalue())
        self.assertTrue(out["verified"])
        self.assertEqual(out["tag"], "agent-payer-auth")

        with tempfile.TemporaryDirectory() as tmp:
            bp = os.path.join(tmp, "body.json")
            with open(bp, "wb") as fh:
                fh.write(b'{"order":"x"}')
            buf2 = io.StringIO()
            with contextlib.redirect_stdout(buf2):
                rc2 = main(["--body", bp, "--authority", "store.test", "--amount", "2500"])
            self.assertEqual(rc2, 0)
            self.assertTrue(json.loads(buf2.getvalue())["verified"])
