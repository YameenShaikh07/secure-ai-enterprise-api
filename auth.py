"""
auth.py - API Key Authentication

Security design decisions (documented for the video explanation):

1. We never store or compare plaintext API keys directly with `==`.
   Using `==` on strings leaks timing information character-by-character,
   which is a textbook timing attack (CWE-208). Instead we hash the
   incoming key with SHA-256 and compare using hmac.compare_digest,
   which runs in constant time regardless of where the strings differ.

2. Valid key hashes are stored server-side only (never the raw key).
   Even if this "database" leaked, raw keys could not be recovered.

3. In a real production system these hashes would live in a secrets
   manager (AWS Secrets Manager / Vault) instead of a Python dict -
   noted as a known limitation for the tradeoff discussion.
"""

import hashlib
import hmac

# --- Mock "secrets store" ---
# In production this would be pulled from a secrets manager, never hardcoded.
# Key: "sk-live-9f3a7c2b1e4d6f8a" (example valid key for the demo)
VALID_API_KEY_HASHES = {
    hashlib.sha256("sk-live-9f3a7c2b1e4d6f8a".encode()).hexdigest(): {
        "client_name": "internal-hr-portal",
        "role": "employee_reader"
    }
}


def hash_key(raw_key: str) -> str:
    return hashlib.sha256(raw_key.encode()).hexdigest()


def verify_api_key(raw_key: str):
    """
    Returns the client metadata dict if the key is valid, else None.
    Uses constant-time comparison to prevent timing side-channel attacks.
    """
    if not raw_key or not isinstance(raw_key, str):
        return None

    incoming_hash = hash_key(raw_key)

    for stored_hash, metadata in VALID_API_KEY_HASHES.items():
        if hmac.compare_digest(incoming_hash, stored_hash):
            return metadata

    return None
