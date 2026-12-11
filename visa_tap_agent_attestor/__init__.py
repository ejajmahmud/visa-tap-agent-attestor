"""TAP Agent Request Attestor: RFC-9421 Signature-Input/Signature signer, verifier, and replay guard."""
from .core import (
    ALLOWED_TAP_TAGS,
    MerchantIntentAttestation,
    NonceReplayError,
    SignatureVerificationError,
    SignedHttpRequest,
    TapAttestationError,
    TapKeyRecord,
    TapRequestSigner,
    TapRequestVerifier,
    TapVerificationResult,
    build_signature_base,
    compute_content_digest,
)

__version__ = "0.1.0"
__all__ = [
    "ALLOWED_TAP_TAGS",
    "MerchantIntentAttestation",
    "NonceReplayError",
    "SignatureVerificationError",
    "SignedHttpRequest",
    "TapAttestationError",
    "TapKeyRecord",
    "TapRequestSigner",
    "TapRequestVerifier",
    "TapVerificationResult",
    "build_signature_base",
    "compute_content_digest",
]
