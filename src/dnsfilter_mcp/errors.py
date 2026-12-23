"""Maps DNSFilter HTTP responses to the SOP error envelope.

Code table per vendor-mcp-development-sop.md SS4.2's fixed vocabulary.
status_code 0 means a network/connection-level failure (no response at
all). DNSFilter's own error body is {"error": "<message>"} (confirmed from
dnsfilter-openapi@2026-10-27's Error schema); that string is surfaced
as-is in `message`.
"""

from ._json import error_envelope

_STATUS_TO_CODE: dict[int, tuple[str, bool]] = {
    0: ("upstream_error", True),
    400: ("invalid_argument", False),
    401: ("unauthorized", False),
    403: ("unauthorized", False),
    404: ("not_found", False),
    422: ("invalid_argument", False),
    429: ("rate_limited", True),
}


def classify(status_code: int) -> tuple[str, bool]:
    if status_code in _STATUS_TO_CODE:
        return _STATUS_TO_CODE[status_code]
    if status_code >= 500:
        return "upstream_error", True
    return "invalid_argument", False


class DNSFilterError(Exception):
    """``write`` marks a failed change: it is never reported as retryable, except a 429 (not carried out)."""

    def __init__(self, status_code: int, message: str, *, write: bool = False, refused: bool | None = None):
        self.status_code = status_code
        self.message = message
        self.write = write
        # True when DNSFilter is known not to have changed anything (a refusal, or a request never sent)
        self.refused = refused
        super().__init__(f"DNSFilter API error {status_code}: {message}")

    @property
    def retryable(self) -> bool:
        return classify(self.status_code)[1] and (not self.write or self.status_code == 429)

    def to_envelope(self) -> str:
        return error_envelope(classify(self.status_code)[0], self.message, self.retryable)
