from unittest.mock import MagicMock, patch

import pytest
from lib import DnsTwistConnector
from stix2 import DomainName


@pytest.mark.parametrize(
    "mx_records",
    [
        ["examp1e.com", "mail.example.com"],
        ["mail.example.com", "examp1e.com"],
    ],
    ids=["self-first", "self-last"],
)
def test_self_referential_mx(mx_records):
    helper = MagicMock()
    connector = DnsTwistConnector(MagicMock(), helper)
    observable = DomainName(value="example.com")
    connector.entity_id = observable.id
    permutation = {"domain": "examp1e.com", "dns_mx": mx_records}

    with (
        patch("lib.connector.dnstwist.run", return_value=[permutation]),
        patch("lib.connector.time.sleep"),
    ):
        result = connector.dns_twist_enrichment(observable)

    assert result == "Success"
    helper.stix2_create_bundle.assert_called_once()
    helper.send_stix2_bundle.assert_called_once_with(
        helper.stix2_create_bundle.return_value
    )
    (objects,) = helper.stix2_create_bundle.call_args.args
    (domain,) = [
        obj
        for obj in objects
        if obj.get("value") == "examp1e.com"
        and "- **MX_RECORDS**: examp1e.com" in obj.x_opencti_description.splitlines()
    ]
    (mail,) = [obj for obj in objects if obj.get("value") == "mail.example.com"]
    (relationship,) = [
        obj for obj in objects if obj.get("relationship_type") == "resolves-to"
    ]
    assert relationship.source_ref == domain.id
    assert relationship.target_ref == mail.id
