"""Contract: a transform creates no custom property; one passed through from a source is accepted."""

from stix2 import AttackPattern, Bundle

from shared.stix_compliance import compliance_errors


def bundle_with(**custom: str) -> tuple[Bundle, str]:
    pattern = AttackPattern(name="Technique", allow_custom=True, **custom)
    return Bundle(objects=[pattern], allow_custom=True), pattern["id"]


def test_standard_bundle_has_no_error() -> None:
    bundle, _ = bundle_with()
    assert compliance_errors(bundle) == []


def test_custom_property_on_an_ordinary_object_is_an_error() -> None:
    bundle, pattern_id = bundle_with(x_created_by_the_transform="1")
    errors = compliance_errors(bundle)
    assert any(pattern_id in error and "x_created_by_the_transform" in error for error in errors)


def test_custom_property_on_a_passed_through_object_is_accepted() -> None:
    bundle, pattern_id = bundle_with(x_mitre_version="1.0")
    assert compliance_errors(bundle, passed_through=[pattern_id]) == []


def test_passing_one_object_through_does_not_excuse_the_others() -> None:
    mitre = AttackPattern(name="Mitre", x_mitre_version="1.0", allow_custom=True)
    ours = AttackPattern(name="Ours", x_mine="1", allow_custom=True)
    errors = compliance_errors(
        Bundle(objects=[mitre, ours], allow_custom=True), passed_through=[mitre["id"]]
    )
    assert len(errors) == 1 and ours["id"] in errors[0]
