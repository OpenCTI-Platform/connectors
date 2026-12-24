"""LogScale queries that search the values of a hunt.

A value matches when a field holds exactly this value: a hunt for `example.com`
does not match `www.example.com`. Regular expressions are used rather than
`field = "value"`, where `*` would be a wildcard.
"""

import ipaddress
import re
from urllib.parse import urlsplit

HOST = "_opencti_host"
EVENTS = "_opencti_events"
FIRST = "_opencti_first"
LAST = "_opencti_last"
_SPECIAL = re.compile(r"([\\.^$|?*+()\[\]{}/])")
_CONTROL = re.compile(r"[\x00-\x1f\x7f]")


def matched_field(position: int) -> str:
    """The field that keeps the value matched in the nth field searched."""
    return f"_opencti_value{position}"


def forms_of(kind: str, value: str) -> list[str]:
    """The ways an event may write a value, letter case aside."""
    if kind == "ipv6":
        try:
            address = ipaddress.IPv6Address(value)
        except ValueError:
            return [value]
        # The Falcon sensor writes every group, without their leading zeros.
        groups = ":".join(f"{int(g, 16):x}" for g in address.exploded.split(":"))
        return list(dict.fromkeys([address.compressed, groups, address.exploded]))
    if kind == "domain":
        name = value.rstrip(".")
        return [name, f"{name}."]
    if kind == "url" and urlsplit(value).path in ("", "/") and "?" not in value:
        root = value.rstrip("/")
        return [root, f"{root}/"]
    return [value]


def ignores_case(kind: str) -> bool:
    """Only the case of a URL means something."""
    return kind != "url"


def normalize(kind: str, value: str) -> str:
    """The same text for every way to write a value."""
    form = forms_of(kind, value)[0]
    return form.lower() if ignores_case(kind) else form


def _alternatives(kind: str, values: list[str]) -> str:
    forms = [form for value in values for form in forms_of(kind, value)]
    return "|".join(_SPECIAL.sub(r"\\\1", form) for form in forms)


def is_searchable(value: str) -> bool:
    """A value with a line break or a control character cannot be written in a query."""
    return bool(value) and not _CONTROL.search(value)


def values_filter(kind: str, fields: list[str], values: list[str]) -> str:
    """The query of the events that hold any of the values."""
    flags = "i" if ignores_case(kind) else ""
    pattern = f"/^(?:{_alternatives(kind, values)})$/{flags}"
    return " or ".join(f"{field} = {pattern}" for field in fields)


def _host(host_fields: list[str]) -> str:
    return f"| {HOST} := coalesce([{', '.join(host_fields)}])"


def _count_by(keys: list[str], limit: int) -> str:
    return (
        f'| default(value="", field=[{", ".join(keys)}], replaceEmpty=true)\n'
        f"| groupBy([{', '.join(keys)}], limit={limit}, function=["
        f"count(as={EVENTS}), min(@timestamp, as={FIRST}), max(@timestamp, as={LAST})])"
    )


def values_summary(
    kind: str, fields: list[str], values: list[str], host_fields: list[str], limit: int
) -> str:
    """Count the events of each value on each host, with their first and last dates.

    An event may hold several values, e.g. as source and as destination: the value
    matched in each field is kept in a field of its own.
    """
    flags = ", flags=i" if ignores_case(kind) else ""
    alternatives = _alternatives(kind, values).replace('"', '\\"')
    matched = [matched_field(position) for position in range(len(fields))]
    lines = [values_filter(kind, fields, values)]
    lines += [
        f'| regex("^(?<{name}>{alternatives})$", field={field}{flags}, strict=false)'
        for name, field in zip(matched, fields, strict=True)
    ]
    lines += [_host(host_fields), _count_by([*matched, HOST], limit)]
    return "\n".join(lines)


def rule_summary(query: str, host_fields: list[str], limit: int) -> str:
    """Count the events of a query on each host, with their first and last dates."""
    # On a new line: the query may end with a comment.
    return "\n".join([query, _host(host_fields), _count_by([HOST], limit)])


def latest(query: str, limit: int) -> str:
    """The latest events of a query."""
    return f"{query}\n| tail({limit})"
