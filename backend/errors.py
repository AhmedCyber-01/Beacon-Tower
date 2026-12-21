"""Typed collection failures. ``retryable`` drives the Celery retry decision."""

from __future__ import annotations

from typing import Any


class CollectionFault(Exception):
    error_type = "collection_error"
    retryable = False

    def __init__(self, message: str, *, retry_after: float | None = None):
        super().__init__(message)
        self.retry_after = retry_after


class TemporaryError(CollectionFault):
    error_type = "temporary_failure"
    retryable = True


class RateLimitedError(CollectionFault):
    error_type = "rate_limited"
    retryable = True


class AuthenticationError(CollectionFault):
    error_type = "authentication_failed"


class AccessRestrictedError(CollectionFault):
    """403, CAPTCHA or bot challenge. We stop; we never try to get around it."""

    error_type = "access_restricted"


class BlockedURLError(CollectionFault):
    error_type = "blocked_url"


class ResponseTooLargeError(CollectionFault):
    error_type = "response_too_large"


class MalformedResponseError(CollectionFault):
    error_type = "malformed_response"


class UnsafeContentError(CollectionFault):
    error_type = "unsafe_content"


class PermanentHTTPError(CollectionFault):
    error_type = "http_error"

    def __init__(self, message: str, *, status: int | None = None, **kwargs: Any):
        super().__init__(message, **kwargs)
        self.status = status


class ConfigurationError(CollectionFault):
    error_type = "configuration_error"
