"""Core Trusted Agent Protocol (TAP) HTTP message signature and merchant-intent attestor."""
import base64
import hashlib
import hmac
import json
import re
import secrets
import time
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, Optional, Sequence, Set, Tuple


ALLOWED_TAP_TAGS: Tuple[str, ...] = ("agent-browser-auth", "agent-payer-auth")

_SIG_INPUT_RE = re.compile(
    r'^sig1=\(([^)]+)\);created=(\d+);expires=(\d+);keyid="([^"]+)";alg="([^"]+)";nonce="([^"]+)";tag="([^"]+)"$'
)
_SIG_RE = re.compile(r'^sig1=:([A-Za-z0-9+/=]+):$')


class TapAttestationError(ValueError):
    """Base error for TAP signature or merchant-intent validation failures."""


class SignatureVerificationError(TapAttestationError):
    """Raised when HTTP signature headers, digest, or HMAC verification fails."""


class NonceReplayError(TapAttestationError):
    """Raised when a TAP request nonce is replayed."""


@dataclass(frozen=True)
class TapKeyRecord:
    key_id: str
    agent_id: str
    shared_secret: str
    algorithm: str = "hmac-sha256"
    active: bool = True


@dataclass(frozen=True)
class MerchantIntentAttestation:
    agent_id: str
    merchant_domain: str
    intent_action: str
    max_amount_minor: int
    currency: str
    issued_at: float
    expires_at: float

    def to_header_value(self) -> str:
        payload = {
            "agentId": self.agent_id,
            "merchantDomain": self.merchant_domain.lower(),
            "intentAction": self.intent_action,
            "maxAmountMinor": self.max_amount_minor,
            "currency": self.currency.upper(),
            "issuedAt": int(self.issued_at),
            "expiresAt": int(self.expires_at),
        }
        raw = json.dumps(payload, sort_keys=True, separators=(",", ":")).encode("utf-8")
        return base64.urlsafe_b64encode(raw).decode("ascii")

    @classmethod
    def from_header_value(cls, value: str) -> "MerchantIntentAttestation":
        try:
            raw = base64.urlsafe_b64decode(value.encode("ascii"))
            data = json.loads(raw.decode("utf-8"))
        except Exception as exc:
            raise TapAttestationError("Malformed X-TAP-Intent-Attestation header") from exc
        return cls(
            agent_id=str(data["agentId"]),
            merchant_domain=str(data["merchantDomain"]).lower(),
            intent_action=str(data["intentAction"]),
            max_amount_minor=int(data["maxAmountMinor"]),
            currency=str(data["currency"]).upper(),
            issued_at=float(data["issuedAt"]),
            expires_at=float(data["expiresAt"]),
        )


@dataclass(frozen=True)
class SignedHttpRequest:
    method: str
    authority: str
    path: str
    headers: Dict[str, str]
    body: bytes = b""


@dataclass(frozen=True)
class TapVerificationResult:
    verified: bool
    key_id: str
    agent_id: str
    tag: str
    nonce: str
    attestation: MerchantIntentAttestation


def compute_content_digest(body: bytes) -> str:
    digest = hashlib.sha256(body).digest()
    return f"sha-256=:{base64.b64encode(digest).decode('ascii')}:"


def build_signature_base(
    method: str,
    authority: str,
    path: str,
    headers: Dict[str, str],
    covered_components: Sequence[str],
    sig_params: str,
) -> str:
    norm_hdrs = {k.lower(): v for k, v in headers.items()}
    lines: list[str] = []
    for comp in covered_components:
        if comp == "@method":
            val = method.upper()
        elif comp == "@authority":
            val = authority.lower()
        elif comp == "@path":
            val = path
        else:
            if comp not in norm_hdrs:
                raise SignatureVerificationError(f"Missing covered header '{comp}' for signature base")
            val = norm_hdrs[comp]
        lines.append(f'"{comp}": {val}')
    lines.append(f'"@signature-params": {sig_params}')
    return "\n".join(lines)


class TapRequestSigner:
    """Signs outbound agent HTTP requests according to Trusted Agent Protocol headers."""

    def __init__(
        self,
        key: TapKeyRecord,
        now_fn: Optional[Callable[[], float]] = None,
    ) -> None:
        if not key.active:
            raise TapAttestationError("Cannot sign with inactive TAP key")
        self.key = key
        self._now_fn = now_fn or time.time

    def sign_request(
        self,
        method: str,
        authority: str,
        path: str,
        body: bytes = b"",
        attestation: Optional[MerchantIntentAttestation] = None,
        tag: str = "agent-browser-auth",
        ttl_seconds: int = 120,
        nonce: Optional[str] = None,
    ) -> SignedHttpRequest:
        if tag not in ALLOWED_TAP_TAGS:
            raise TapAttestationError(f"Unsupported TAP tag '{tag}'")
        if ttl_seconds <= 0:
            raise ValueError("ttl_seconds must be positive")
        now = int(self._now_fn())
        expires = now + ttl_seconds
        req_nonce = nonce or secrets.token_hex(12)

        headers: Dict[str, str] = {
            "content-digest": compute_content_digest(body),
        }
        covered = ["@method", "@authority", "@path", "content-digest"]
        if attestation is not None:
            headers["x-tap-intent-attestation"] = attestation.to_header_value()
            covered.append("x-tap-intent-attestation")

        comp_str = " ".join(f'"{c}"' for c in covered)
        sig_params = (
            f'({comp_str});created={now};expires={expires};'
            f'keyid="{self.key.key_id}";alg="{self.key.algorithm}";nonce="{req_nonce}";tag="{tag}"'
        )
        base = build_signature_base(method, authority, path, headers, covered, sig_params)
        mac = hmac.new(self.key.shared_secret.encode("utf-8"), base.encode("utf-8"), hashlib.sha256).digest()
        headers["signature-input"] = f"sig1={sig_params}"
        headers["signature"] = f"sig1=:{base64.b64encode(mac).decode('ascii')}:"
        return SignedHttpRequest(
            method=method.upper(),
            authority=authority.lower(),
            path=path,
            headers=headers,
            body=body,
        )


class TapRequestVerifier:
    """Verifies TAP HTTP signatures, digests, nonces, and merchant-intent attestations."""

    def __init__(
        self,
        keys: Dict[str, TapKeyRecord],
        now_fn: Optional[Callable[[], float]] = None,
        clock_skew_seconds: int = 30,
    ) -> None:
        self._keys = dict(keys)
        self._now_fn = now_fn or time.time
        self.clock_skew_seconds = clock_skew_seconds
        self._seen_nonces: Dict[str, int] = {}

    def _evict_expired_nonces(self, now: int) -> None:
        expired = [n for n, exp in self._seen_nonces.items() if exp < now - self.clock_skew_seconds]
        for n in expired:
            del self._seen_nonces[n]

    def verify_request(
        self,
        request: SignedHttpRequest,
        expected_authority: str,
        required_action: Optional[str] = None,
        amount_minor: Optional[int] = None,
        currency: Optional[str] = None,
    ) -> TapVerificationResult:
        norm = {k.lower(): v for k, v in request.headers.items()}
        sig_input = norm.get("signature-input", "")
        sig_val = norm.get("signature", "")

        m_in = _SIG_INPUT_RE.match(sig_input)
        m_sig = _SIG_RE.match(sig_val)
        if not m_in or not m_sig:
            raise SignatureVerificationError("Missing or malformed Signature-Input / Signature header")

        comp_raw, created_s, expires_s, key_id, alg, nonce, tag = m_in.groups()
        if tag not in ALLOWED_TAP_TAGS:
            raise SignatureVerificationError(f"Invalid TAP tag '{tag}'")
        if alg != "hmac-sha256":
            raise SignatureVerificationError(f"Unsupported TAP signature alg '{alg}'")

        key = self._keys.get(key_id)
        if key is None or not key.active:
            raise SignatureVerificationError(f"Unknown or inactive TAP key '{key_id}'")

        created = int(created_s)
        expires = int(expires_s)
        now = int(self._now_fn())
        if created > now + self.clock_skew_seconds:
            raise SignatureVerificationError("Signature created timestamp is in the future")
        if now - self.clock_skew_seconds > expires:
            raise SignatureVerificationError("TAP signature has expired")

        self._evict_expired_nonces(now)
        if nonce in self._seen_nonces:
            raise NonceReplayError(f"TAP nonce '{nonce}' replay detected")

        if request.authority.lower() != expected_authority.lower():
            raise SignatureVerificationError("Request authority mismatch")

        expected_digest = compute_content_digest(request.body)
        if not hmac.compare_digest(norm.get("content-digest", ""), expected_digest):
            raise SignatureVerificationError("Content-Digest does not match request body")

        covered = [c.strip().strip('"') for c in comp_raw.split()]
        for required_comp in ("@method", "@authority", "@path", "content-digest"):
            if required_comp not in covered:
                raise SignatureVerificationError(f"Signature must cover '{required_comp}'")

        sig_params = sig_input[len("sig1="):]
        base = build_signature_base(request.method, request.authority, request.path, norm, covered, sig_params)
        expected_mac = hmac.new(key.shared_secret.encode("utf-8"), base.encode("utf-8"), hashlib.sha256).digest()
        try:
            provided_mac = base64.b64decode(m_sig.group(1).encode("ascii"), validate=True)
        except Exception as exc:
            raise SignatureVerificationError("Invalid base64 signature bytes") from exc

        if not hmac.compare_digest(expected_mac, provided_mac):
            raise SignatureVerificationError("HMAC signature verification failed")

        att_hdr = norm.get("x-tap-intent-attestation")
        if not att_hdr or "x-tap-intent-attestation" not in covered:
            raise TapAttestationError("Signed x-tap-intent-attestation header is required")
        att = MerchantIntentAttestation.from_header_value(att_hdr)
        if att.agent_id != key.agent_id:
            raise TapAttestationError("Attestation agentId does not match signing key agentId")
        if att.merchant_domain != expected_authority.lower():
            raise TapAttestationError("Attestation merchantDomain does not match target authority")
        if now > att.expires_at:
            raise TapAttestationError("Merchant-intent attestation has expired")
        if required_action and att.intent_action != required_action:
            raise TapAttestationError(f"Intent action '{att.intent_action}' does not permit '{required_action}'")
        if amount_minor is not None and amount_minor > att.max_amount_minor:
            raise TapAttestationError("Requested amount exceeds attested maxAmountMinor")
        if currency is not None and currency.upper() != att.currency:
            raise TapAttestationError("Requested currency does not match attested currency")

        self._seen_nonces[nonce] = expires
        return TapVerificationResult(
            verified=True,
            key_id=key_id,
            agent_id=key.agent_id,
            tag=tag,
            nonce=nonce,
            attestation=att,
        )
