"""CLI for TAP Agent Request Attestor."""
import argparse
import json
from typing import List, Optional
from .core import (
    MerchantIntentAttestation,
    TapKeyRecord,
    TapRequestSigner,
    TapRequestVerifier,
)


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Sign and verify a TAP HTTP agent request")
    parser.add_argument("--body", help="Path to HTTP request body JSON file")
    parser.add_argument("--authority", default="merchant.example", help="Target merchant domain")
    parser.add_argument("--action", default="checkout", help="Merchant intent action")
    parser.add_argument("--amount", type=int, default=8500, help="Amount in minor units")
    args = parser.parse_args(argv)

    if args.body:
        with open(args.body, "rb") as fh:
            body = fh.read()
    else:
        body = json.dumps({"cartId": "cart-demo-1", "amountMinor": args.amount}).encode("utf-8")

    key = TapKeyRecord(key_id="tap-key-demo", agent_id="agent-buyer-7", shared_secret="demo-tap-secret")
    signer = TapRequestSigner(key, now_fn=lambda: 1000.0)
    verifier = TapRequestVerifier({"tap-key-demo": key}, now_fn=lambda: 1002.0)

    att = MerchantIntentAttestation(
        agent_id="agent-buyer-7",
        merchant_domain=args.authority,
        intent_action=args.action,
        max_amount_minor=max(args.amount, 10000),
        currency="USD",
        issued_at=1000.0,
        expires_at=1500.0,
    )
    signed = signer.sign_request("POST", args.authority, "/v1/checkout", body=body, attestation=att, tag="agent-payer-auth")
    res = verifier.verify_request(signed, expected_authority=args.authority, required_action=args.action, amount_minor=args.amount, currency="USD")

    print(
        json.dumps(
            {
                "verified": res.verified,
                "keyId": res.key_id,
                "agentId": res.agent_id,
                "tag": res.tag,
                "signatureInput": signed.headers["signature-input"],
                "contentDigest": signed.headers["content-digest"],
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
