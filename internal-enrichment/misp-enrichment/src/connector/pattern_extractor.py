"""Extract the observable values to look up in MISP from a STIX 2.1 indicator pattern."""

import re

# A quoted STIX string literal, with its escaped characters
_LITERAL = r"'((?:\\.|[^'\\])*)'"
# Object paths supported in a comparison `<object path> = '<value>'`
# or `<object path> IN ('<value>', ...)`
_OBJECT_PATHS = [
    r"ipv4-addr:value",
    r"ipv6-addr:value",
    r"domain-name:value",
    r"url:value",
    r"email-addr:value",
    # file:hashes.MD5, file:hashes.'SHA-1', file:hashes.'SHA-256', file:hashes.'SHA-512'
    r"file:hashes\.(?:'[\w-]+'|\"[\w-]+\"|[\w-]+)",
]
_PATTERN_RULES: list[re.Pattern] = [
    re.compile(
        rf"{path}\s*(?:=\s*{_LITERAL}|IN\s*\(((?:\s*{_LITERAL}\s*,?)+)\s*\))",
        re.IGNORECASE,
    )
    for path in _OBJECT_PATHS
]
_LITERAL_RULE = re.compile(_LITERAL)


def _unescape(value: str) -> str:
    return re.sub(r"\\(.)", r"\1", value)


def extract_values_from_pattern(pattern: str) -> list[str]:
    """
    Return the distinct values of the supported comparisons of a STIX pattern, in order.

    Example: `[ipv4-addr:value = '1.2.3.4'] OR [file:hashes.MD5 IN ('abc', 'def')]`
    returns `["1.2.3.4", "abc", "def"]`.
    """
    values: list[str] = []
    for regex in _PATTERN_RULES:
        for match in regex.finditer(pattern):
            if match.group(1) is not None:
                literals = [match.group(1)]
            else:
                literals = _LITERAL_RULE.findall(match.group(2))
            for literal in literals:
                value = _unescape(literal).strip()
                if value and value not in values:
                    values.append(value)
    return values
