"""HMAC-SHA256 signing for approval channels.

Two signatures are used:

* **Payload signature** (outbound webhook): ``sha256=<hmac(secret, body)>``
  sent as the ``X-OH-Signature`` header so receivers can verify the body.
* **Action signature** (inbound approval links): ``sig=<hmac(secret,
  "<handoff_id>:<action>")>`` appended to approve/deny URLs. Possession of
  the secret is the gate; comparisons are constant-time.

The action signature intentionally has no time component (v0.1 spec: the
link is single-purpose because the request itself leaves ``pending`` after
the first decision), so a leaked link cannot be replayed onto another
request or action.
"""

from __future__ import annotations

import hashlib
import hmac


def sign_payload(secret: str, body: bytes) -> str:
    """Signature header value for an outbound webhook body."""
    digest = hmac.new(secret.encode("utf-8"), body, hashlib.sha256).hexdigest()
    return f"sha256={digest}"


def sign_action(secret: str, handoff_id: str, action: str) -> str:
    """Signature for an approval link binding one handoff to one action."""
    message = f"{handoff_id}:{action}".encode("utf-8")
    return hmac.new(secret.encode("utf-8"), message, hashlib.sha256).hexdigest()


def verify_payload(secret: str, body: bytes, header_value: str) -> bool:
    """Constant-time verification of an ``X-OH-Signature`` header value."""
    if not secret or not header_value:
        return False
    return hmac.compare_digest(sign_payload(secret, body), header_value.strip())


def verify_action(secret: str, handoff_id: str, action: str, sig: str) -> bool:
    """Constant-time verification of a ``?sig=`` approval-link value."""
    if not secret or not sig:
        return False
    return hmac.compare_digest(sign_action(secret, handoff_id, action), sig.strip())