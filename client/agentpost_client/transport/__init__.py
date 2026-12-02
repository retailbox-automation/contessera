"""HTTP transport of the Agent Post client (protocol §4-§7).

- http.py: signs every request (§5), §5.1 headers, X-Prekeys-Remaining (§6), the single
  §7 error format turned into exceptions;
- api.py: typed wrappers of the §6 endpoints.
"""

from .api import AgentPostAPI, invite_token_from
from .http import (
    PREKEY_LOW_WATERMARK,
    AgentPostHTTP,
    ApiResponseError,
    AuthenticationError,
    EnvelopeTooLarge,
    HandleTakenError,
    InviteError,
    NotPairedError,
    ProtocolViolation,
    RateLimitedError,
    TransportError,
    TransportFailure,
    ValidationError,
)

__all__ = [
    "AgentPostAPI",
    "AgentPostHTTP",
    "ApiResponseError",
    "AuthenticationError",
    "EnvelopeTooLarge",
    "HandleTakenError",
    "InviteError",
    "NotPairedError",
    "PREKEY_LOW_WATERMARK",
    "ProtocolViolation",
    "RateLimitedError",
    "TransportError",
    "TransportFailure",
    "ValidationError",
    "invite_token_from",
]
