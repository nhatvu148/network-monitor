"""
Custom exceptions for IPLookup library
"""


class IPLookupError(Exception):
    """Base exception for IP lookup errors"""
    pass


class RateLimitError(IPLookupError):
    """Raised when API rate limit is exceeded"""
    def __init__(self, message, retry_after=60):
        super().__init__(message)
        self.retry_after = retry_after


class DatabaseError(IPLookupError):
    """Raised when database operations fail"""
    pass


class InvalidIPError(IPLookupError):
    """Raised when IP address is invalid"""
    pass


class SourceUnavailableError(IPLookupError):
    """Raised when a lookup source is unavailable"""
    pass