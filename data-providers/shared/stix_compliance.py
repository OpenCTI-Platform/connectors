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

from stix2 import Bundle, parse
from stix2.exceptions import STIXError

# The validator tags each warning with the code of its check.
RELATIONSHIP_TYPES_CHECK = "{202}"


def compliance_errors(bundle: Bundle) -> list[str]:
    """Errors of ``bundle``, and its relationships of a non-suggested type.

    Two checks: the OASIS validator, which only warns about custom properties
    and objects, and ``stix2`` parsing without ``allow_custom``, which refuses
    any custom property or object that is not a registered shared extension.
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
        parse(payload, allow_custom=False)
    except STIXError as error:
        errors.append(f"stix2: {error}")
    return errors
