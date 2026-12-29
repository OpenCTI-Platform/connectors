"""One-line rendering of an error for the log."""


def error_line(error: BaseException) -> str:
    """An error as one line, ``<ExceptionType>: <message>``. The traceback goes to DEBUG."""
    return f"{type(error).__name__}: {error}"
