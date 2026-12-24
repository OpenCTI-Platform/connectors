"""Failures of a hunt.

Their message is reported to OpenCTI and read by analysts. It may quote a query
or a value, so it is never logged.
"""


class HuntError(Exception):
    """A search that failed. The other searches of the hunt go on."""


class HuntQueryTimeoutError(HuntError):
    """A search that took longer than one query may."""


class HuntAccessError(HuntError):
    """The platform refuses the connector: no other search can succeed."""


class HuntTimeLimitError(HuntError):
    """The hunt used all its time: what was not searched yet is not searched."""


class HuntCancelledError(Exception):
    """The hunt was cancelled in OpenCTI: nothing is reported."""
