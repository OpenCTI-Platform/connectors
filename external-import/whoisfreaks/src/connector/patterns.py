"""STIX patterns shared by the WhoisFreaks processors."""

from __future__ import annotations

import stix2


def domain_pattern(domain: str) -> str:
    """Build the STIX pattern that matches a domain name.

    stix2 escapes the value, backslashes first and single quotes second.
    Escaping the quotes alone leaves a backslash of the value in the string
    literal, where it starts an escape sequence: the pattern is then invalid,
    or it matches another value. CR and LF are replaced with a space so the
    pattern stays on a single line.
    """
    value = domain.replace("\r", " ").replace("\n", " ")
    comparison = stix2.EqualityComparisonExpression(
        stix2.ObjectPath("domain-name", ["value"]),
        stix2.StringConstant(value),
    )
    return f"[{comparison}]"
