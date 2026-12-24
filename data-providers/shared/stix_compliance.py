"""STIX 2.1 compliance of a transform's bundle, for the providers' tests.

Compliance is checked on the bundle as the transform returns it, with the
OASIS validator in its default mode: no error allowed. Strict mode is not used:
it turns every SHOULD into an error, such as the UUIDv5 id STIX itself requires
for observables. One SHOULD is kept as an error: relationship types STIX 2.1
does not suggest for their source and target types (check 202).

``stix2-validator`` is a development dependency: import this module from
tests only.
"""

import json
from collections.abc import Iterable
from typing import Any

from stix2 import Bundle, parse
from stix2.exceptions import STIXError
from stix2.v21.base import _STIXBase21

# The validator tags each warning with the code of its check.
RELATIONSHIP_TYPES_CHECK = "{202}"


def _custom_content(obj: Any) -> list[str]:
    """The custom properties of a parsed object, or its type when the object is custom."""
    if not isinstance(obj, _STIXBase21):
        return [f"custom object of type {obj['type']}"]
    return [name for name in obj if name not in type(obj)._properties]


def compliance_errors(bundle: Bundle, passed_through: Iterable[str] = ()) -> list[str]:
    """Errors of ``bundle``, and its relationships of a non-suggested type.

    Two checks: the OASIS validator, which only warns about custom properties
    and objects, and the custom content of the objects. A transform never creates
    a custom property or object, so any found on an object is an error, except on
    the objects whose ids are in ``passed_through``: those taken unchanged from a
    reference source (such as MITRE's attack patterns, with their ``x_mitre_*``).
    """
    from stix2validator import ValidationOptions, validate_parsed_json

    payload = json.loads(bundle.serialize())
    result = validate_parsed_json(payload, ValidationOptions(strict=False))
    results = result if isinstance(result, list) else [result]
    errors = [str(error) for item in results for error in item.errors]
    errors += [
        str(warning)
        for item in results
        for warning in item.warnings
        if RELATIONSHIP_TYPES_CHECK in str(warning)
    ]
    try:
        parsed = parse(payload, allow_custom=True)
    except STIXError as error:
        errors.append(f"stix2: {error}")
        return errors
    allowed = set(passed_through)
    for obj in parsed.objects:
        if obj["id"] not in allowed and (custom := _custom_content(obj)):
            errors.append(f"stix2: {obj['id']} has custom content: {', '.join(custom)}")
    return errors
