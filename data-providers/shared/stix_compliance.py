"""STIX 2.1 compliance of a transform's bundle, for the providers' tests.

A transform returns objects that may carry ``x_temporary_*`` properties,
removed later by the connector. Compliance is checked on the bundle without
them, with the OASIS validator in its default mode: no error allowed. Strict
mode is not used: it turns every SHOULD into an error, such as the UUIDv5 id
STIX itself requires for observables.

``stix2-validator`` is a development dependency: import this module from
tests only.
"""

import json
from typing import Any

from stix2 import Bundle, parse
from stix2.exceptions import STIXError

TEMPORARY_PREFIX = "x_temporary_"


def strip_temporary_properties(payload: dict[str, Any]) -> dict[str, Any]:
    """Serialized bundle without the top-level ``x_temporary_*`` properties."""
    return {
        **payload,
        "objects": [
            {k: v for k, v in obj.items() if not k.startswith(TEMPORARY_PREFIX)}
            for obj in payload.get("objects", [])
        ],
    }


def compliance_errors(bundle: Bundle) -> list[str]:
    """Errors of ``bundle`` once its temporary properties are removed.

    Two checks: the OASIS validator, which only warns about custom properties
    and objects, and ``stix2`` parsing without ``allow_custom``, which refuses
    any custom property or object that is not a registered shared extension.
    """
    from stix2validator import ValidationOptions, validate_parsed_json

    payload = strip_temporary_properties(json.loads(bundle.serialize()))
    result = validate_parsed_json(payload, ValidationOptions(strict=False))
    results = result if isinstance(result, list) else [result]
    errors = [str(error) for item in results for error in item.errors]
    try:
        parse(payload, allow_custom=False)
    except STIXError as error:
        errors.append(f"stix2: {error}")
    return errors
