import json

from connector import MitreAtlas


def test_prefer_atlas_ids_overrides_attack_id_on_dual_reference_objects():
    """ATLAS objects that also reference ATT&CK must keep the ATLAS id."""
    bundle = {
        "type": "bundle",
        "objects": [
            {
                "type": "attack-pattern",
                "id": "attack-pattern--c02f812d-59cc-5366-b1aa-7eb05154b772",
                "external_references": [
                    {"source_name": "mitre-atlas", "external_id": "AML.T0000"},
                    {"source_name": "mitre-attack", "external_id": "T1596"},
                ],
            },
            {
                "type": "course-of-action",
                "id": "course-of-action--00000000-0000-4000-8000-000000000001",
                "external_references": [
                    {"source_name": "mitre-atlas", "external_id": "AML.M0000"},
                    {"source_name": "mitre-attack", "external_id": "M1000"},
                ],
            },
            {
                "type": "attack-pattern",
                "id": "attack-pattern--00000000-0000-4000-8000-000000000002",
                "external_references": [
                    {"source_name": "mitre-atlas", "external_id": "AML.T0001"},
                ],
            },
            {"type": "relationship", "id": "relationship--1"},
        ],
    }

    result = json.loads(MitreAtlas.prefer_atlas_ids(json.dumps(bundle)))

    ids = [obj.get("x_mitre_id") for obj in result["objects"]]
    assert ids == ["AML.T0000", "AML.M0000", "AML.T0001", None]
