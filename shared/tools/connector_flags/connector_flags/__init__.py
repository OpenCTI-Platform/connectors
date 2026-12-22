"""OpenCTI connector flags.

Checks the criteria of a connector manifest flag (for example
``manager_supported``), then turns it on. It never turns a flag off.

Usage:
    connector-flags check external-import/myconnector
    connector-flags apply external-import/myconnector
"""

__version__ = "0.1.0"
