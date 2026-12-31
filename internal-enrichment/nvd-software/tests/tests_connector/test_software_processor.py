"""Tests of `SoftwareProcessor`, with a mock NVD client."""

from datetime import datetime, timedelta, timezone

import pytest
import requests
from conftest import (
    build_cve,
    build_match,
    build_message,
    build_processor,
    build_record,
)
from connector.enrichment_processors.software_processor import SoftwareData, Target
from connectors_sdk import ApiNotFoundError
from connectors_sdk.connectors.internal_enrichment.exceptions import (
    UnsupportedEntityError,
)
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.models import (
    CourseOfAction,
    Note,
    OrganizationAuthor,
    Relationship,
    TLPMarking,
    Vulnerability,
)
from nvd_client import Cpe
from nvd_client.models import CpeTitle

SERVER = "microsoft:sharepoint_server"
ALL = ":*:*:*:*:*:*:*"
# The other name of `SERVER` in NVD
ENTERPRISE = "microsoft:sharepoint_enterprise_server"


def both_names(version):
    return [f"cpe:2.3:a:{product}:{version}{ALL}" for product in (SERVER, ENTERPRISE)]


def names(target):
    return [cpe.name for cpe in target.cpes]


def one(objects, model):
    [found] = [item for item in objects if isinstance(item, model)]
    return found


# ---------------------------------------------------------------------------
# collect(): what is searched
# ---------------------------------------------------------------------------


def test_a_cpe_with_a_version_should_be_used_directly():
    processor = build_processor()
    cpe = f"cpe:2.3:a:{SERVER}:2019{ALL}"

    data = processor.collect(build_message(name="SharePoint", cpe=cpe))

    assert names(data.target) == both_names("2019")
    assert data.target.version == "2019"
    processor.client.search_cpes.assert_not_called()
    processor.client.get_cves_by_product.assert_not_called()
    calls = processor.client.get_cves_by_version.call_args_list
    assert [call.args[0].name for call in calls] == both_names("2019")


def test_the_version_of_the_software_should_complete_its_cpe():
    data = build_processor().collect(
        build_message(name="x", cpe=f"cpe:2.3:a:{SERVER}:*{ALL}", version="2016")
    )
    assert names(data.target) == both_names("2016")


def test_a_software_without_version_should_search_the_whole_family(sharepoint_records):
    processor = build_processor()
    processor.client.search_cpes.return_value = sharepoint_records

    data = processor.collect(build_message(name="Microsoft SharePoint"))

    assert data.target.version is None
    assert data.target.origin == "family"
    assert processor.client.get_cves_by_product.call_count == 4
    processor.client.get_cves_by_version.assert_not_called()


def test_a_version_should_restrict_a_family(sharepoint_records):
    processor = build_processor()
    processor.client.search_cpes.return_value = sharepoint_records

    data = processor.collect(build_message(name="Microsoft SharePoint", version="2019"))

    assert names(data.target) == both_names("2019")


def test_a_version_at_the_end_of_the_name_should_be_used(sharepoint_records):
    processor = build_processor()
    processor.client.search_cpes.return_value = sharepoint_records

    data = processor.collect(build_message(name="Microsoft SharePoint Server 2019"))

    assert names(data.target) == both_names("2019")


def test_a_number_that_is_part_of_the_product_should_not_be_a_version():
    processor = build_processor()
    processor.client.search_cpes.return_value = [
        build_record("microsoft:windows_10:1607")
    ]
    data = processor.collect(build_message(name="Windows 10", vendor="Microsoft"))
    assert data.target.version is None
    assert [cpe.product.product for cpe in data.target.cpes] == ["windows_10"]


def test_an_invalid_cpe_should_fall_back_to_the_name(sharepoint_records):
    processor = build_processor()
    processor.client.search_cpes.return_value = sharepoint_records
    message = build_message(name="SharePoint Server", cpe="invalid")
    data = processor.collect(message)
    assert data.target.origin == "name"
    assert processor.warnings == [
        "the CPE of the software is invalid (invalid), its name was used instead",
        "the version is unknown, all the versions were searched",
    ]
    processor.converter.create_note = True
    note = one(processor.transform(data, message), Note)
    assert "- **Invalid CPE, not used:** `invalid`" in note.content


def test_a_valid_cpe_should_give_no_warning():
    processor = build_processor(create_note=True)
    objects = processor.process(build_message(**VERSION_2019))
    assert processor.warnings == []
    assert "Invalid CPE" not in one(objects, Note).content


def test_max_products_should_limit_a_family(sharepoint_records):
    processor = build_processor(max_products=1)
    processor.client.search_cpes.return_value = sharepoint_records
    data = processor.collect(build_message(name="Microsoft SharePoint"))
    assert len(data.target.cpes) == 1
    assert len(data.target.ignored_products) == 2


@pytest.mark.parametrize(
    "vendors, reason",
    [
        (
            [],
            "Software not found in NVD: check its name and its vendor, or set its CPE",
        ),
        (
            ["one", "two"],
            "Several vendors match the software (one:portal, two:portal): "
            "set its vendor or its CPE",
        ),
        (
            ["a", "b", "c", "d", "e", "f"],
            "Several vendors match the software (a:portal, b:portal, c:portal, "
            "d:portal, e:portal, ...): set its vendor or its CPE",
        ),
    ],
)
def test_an_unknown_or_ambiguous_software_should_be_skipped_with_a_reason(
    vendors, reason
):
    processor = build_processor()
    processor.client.search_cpes.return_value = [
        build_record(f"{vendor}:portal:1") for vendor in vendors
    ]
    with pytest.raises(UnsupportedEntityError) as error:
        processor.process(build_message(name="Portal"))
    assert str(error.value) == reason
    processor.client.get_cves_by_product.assert_not_called()


@pytest.mark.parametrize(
    "error", [ApiNotFoundError("Invalid apiKey."), requests.ConnectionError("down")]
)
def test_an_nvd_failure_should_not_look_like_an_absence_of_vulnerability(error):
    processor = build_processor()
    processor.client.search_cpes.side_effect = error
    with pytest.raises(DataRetrievalError):
        processor.collect(build_message(name="SharePoint"))


# ---------------------------------------------------------------------------
# collect(): which vulnerabilities are kept
# ---------------------------------------------------------------------------

NO_VERSION = {"name": "x", "cpe": f"cpe:2.3:a:{SERVER}:*{ALL}"}
VERSION_2019 = {"name": "x", "cpe": f"cpe:2.3:a:{SERVER}:2019{ALL}"}


def test_a_product_that_is_only_the_platform_should_not_be_vulnerable():
    processor = build_processor()
    processor.client.get_cves_by_product.return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019")),
        build_cve(
            "CVE-2",
            build_match("other:plugin:1"),
            build_match(f"{SERVER}:*", vulnerable=False),
        ),
        build_cve("CVE-3", build_match(f"{SERVER}_client_sdk:1")),
    ]
    data = processor.collect(build_message(**NO_VERSION))
    # CVE-3 has no criteria about the product: the answer of NVD is trusted
    assert {cve.id for cve in data.cves} == {"CVE-1", "CVE-3"}


def test_a_version_that_is_only_the_platform_should_not_be_vulnerable():
    processor = build_processor()
    processor.client.get_cves_by_version.return_value = [
        # As CVE-2007-4723 for Apache HTTP Server
        build_cve(
            "CVE-1",
            build_match("other:plugin:1"),
            build_match(f"{SERVER}:*", vulnerable=False),
        ),
        # Another version is vulnerable, this one is not
        build_cve(
            "CVE-2",
            build_match(f"{SERVER}:2016"),
            build_match(f"{SERVER}:2019", vulnerable=False),
        ),
        build_cve("CVE-3", build_match(f"{SERVER}:2019")),
    ]
    data = processor.collect(build_message(**VERSION_2019))
    assert [cve.id for cve in data.cves] == ["CVE-3"]


@pytest.mark.parametrize(
    "include, expected", [(True, {"CVE-1", "CVE-2"}), (False, {"CVE-1"})]
)
def test_unbounded_matches_should_be_counted_and_optional(include, expected):
    processor = build_processor(include_unbounded_matches=include)
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019")),
        build_cve("CVE-2", build_match(f"{SERVER}:*")),
    ]
    data = processor.collect(build_message(**VERSION_2019))
    assert {cve.id for cve in data.cves} == expected
    assert data.unbounded_count == 1


@pytest.mark.parametrize(
    "software, method",
    [
        (NO_VERSION, "get_cves_by_product"),
        (VERSION_2019, "get_cves_by_version"),
    ],
)
def test_a_period_should_limit_the_vulnerabilities(software, method):
    processor = build_processor(modified_within_days=30)
    getattr(processor.client, method).return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019"))
    ]
    objects = processor.process(build_message(**software))

    since = getattr(processor.client, method).call_args.args[1]
    expected = datetime.now(timezone.utc) - timedelta(days=30)
    assert abs(expected - since) < timedelta(minutes=1)
    assert one(objects, Vulnerability).name == "CVE-1"


@pytest.mark.parametrize("days", [0, 30])
@pytest.mark.parametrize(
    "options, expected",
    [({}, 0), ({"create_note": False}, 0), ({"create_note": True}, 1)],
)
def test_the_note_should_only_depend_on_its_setting(options, expected, days):
    processor = build_processor(modified_within_days=days, **options)
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019"))
    ]
    objects = processor.process(build_message(**VERSION_2019))
    assert len([item for item in objects if isinstance(item, Note)]) == expected


def test_the_note_should_give_the_period():
    processor = build_processor(modified_within_days=30, create_note=True)
    before = datetime.now(timezone.utc)
    data = processor.collect(build_message(**VERSION_2019))
    start, end = data.period
    assert end - start == timedelta(days=30)
    assert before <= end <= datetime.now(timezone.utc)
    # The dates of the note are the ones of the request
    assert processor.client.get_cves_by_version.call_args.args[1] == start

    [note] = [
        item
        for item in processor.transform(data, build_message(**VERSION_2019))
        if isinstance(item, Note)
    ]
    assert f"**Period:** from {start:%Y-%m-%d} to {end:%Y-%m-%d} (UTC)" in note.content


def test_the_note_should_say_that_there_is_no_period():
    processor = build_processor(create_note=True)
    note = one(processor.process(build_message(**VERSION_2019)), Note)
    assert "**Period:** all the vulnerabilities" in note.content


def test_without_period_all_the_vulnerabilities_should_be_requested():
    processor = build_processor()
    processor.collect(build_message(**VERSION_2019))
    assert processor.client.get_cves_by_version.call_args.args[1] is None


def test_the_limit_should_keep_the_exploited_then_the_most_severe():
    processor = build_processor(max_vulnerabilities=2)
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", score=5.0),
        build_cve("CVE-2", score=9.8),
        build_cve("CVE-3", score=4.0, cisaExploitAdd="2025-07-20"),
    ]
    data = processor.collect(build_message(**VERSION_2019))
    assert [cve.id for cve in data.cves] == ["CVE-3", "CVE-2"]
    assert data.total_cves == 3


# ---------------------------------------------------------------------------
# transform()
# ---------------------------------------------------------------------------


@pytest.fixture
def full_cve():
    """A CVE with the structure of CVE-2025-53770."""
    return build_cve(
        "CVE-2025-53770",
        build_match(f"{SERVER}:2016"),
        build_match(f"{SERVER}:2019"),
        cveTags=[{"sourceIdentifier": "x", "tags": ["disputed"]}],
        metrics={
            "cvssMetricV31": [
                {
                    "type": "Secondary",
                    "cvssData": {"baseScore": 1.0, "baseSeverity": "LOW"},
                },
                {
                    "type": "Primary",
                    "cvssData": {
                        "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                        "baseScore": 9.8,
                        "baseSeverity": "CRITICAL",
                        "attackVector": "NETWORK",
                    },
                },
            ],
            "cvssMetricV40": [
                {"type": "Primary", "cvssData": {"baseSeverity": "NONE"}}
            ],
            "ssvcV203": [
                {
                    "ssvcData": {
                        "options": [
                            {"exploitation": "poc"},
                            {"automatable": "yes"},
                            {"technicalImpact": "total"},
                        ]
                    }
                }
            ],
        },
        weaknesses=[
            {"description": [{"lang": "en", "value": "CWE-502"}]},
            {"description": [{"lang": "en", "value": "CWE-502"}]},
            {"description": [{"lang": "en", "value": "NVD-CWE-noinfo"}]},
        ],
        references=[
            {"url": "https://a.example", "source": "vendor", "tags": ["Patch"]},
            {"url": "https://a.example", "source": "other"},
        ],
        cisaExploitAdd="2025-07-20",
        cisaActionDue="2025-07-21",
        cisaRequiredAction="Disconnect the server.",
        cisaVulnerabilityName="SharePoint Deserialization",
    )


def test_transform_should_convert_everything(full_cve):
    processor = build_processor(create_note=True)
    processor.client.get_cves_by_version.return_value = [full_cve]
    processor.client.get_cpes.return_value = [
        build_record(
            f"{SERVER}:2019",
            title="Microsoft SharePoint Server 2019",
            refs=[{"ref": "https://microsoft.example", "type": "Vendor"}],
        )
    ]
    message = build_message(**VERSION_2019)

    objects = processor.process(message)

    author = one(objects, OrganizationAuthor)
    assert author.name == "NIST NVD"
    assert one(objects, TLPMarking).level == "clear"

    vulnerability = one(objects, Vulnerability)
    assert vulnerability.name == "CVE-2025-53770"
    assert vulnerability.cvss_v3_base_score == 9.8
    assert vulnerability.cvss_v3_base_severity == "CRITICAL"
    assert vulnerability.cvss_v4_base_severity is None  # "NONE" is not in OpenCTI
    assert vulnerability.cwe_ids == ["CWE-502"]
    assert vulnerability.labels == ["disputed"]
    assert vulnerability.is_cisa_kev is True
    assert vulnerability.ssvc_exploitation == "proof_of_concept"
    assert vulnerability.ssvc_automatable == "yes"
    assert vulnerability.ssvc_technical_impact == "total"
    assert [item.source_name for item in vulnerability.external_references] == [
        "NIST NVD",
        "CISA KEV",
        "vendor",
    ]

    action = one(objects, CourseOfAction)
    assert "Disconnect the server." in action.description
    assert "for US federal agencies" in action.description
    has, mitigates = [item for item in objects if isinstance(item, Relationship)]
    assert (has.type, has.source.id) == ("has", message.stix_entity.id)
    assert has.target.id == mitigates.target.id == vulnerability.id
    assert mitigates.source.id == action.id
    # Only the criteria of the version of the software
    assert has.description == (
        "Affected according to NVD: microsoft:sharepoint_server 2019."
    )

    software = one(objects, dict)
    assert software["id"] == message.stix_entity.id
    assert "created_by_ref" not in software and "object_marking_refs" not in software
    assert {"NIST NVD", "Vendor"} <= {
        item["source_name"] for item in software["x_opencti_external_references"]
    }

    note = one(objects, Note)
    assert note.objects[0].id == message.stix_entity.id
    assert "**Known exploited (CISA KEV):** 1" in note.content


def test_the_software_should_keep_the_id_of_opencti():
    """OpenCTI computes the id from the name in lower case, unlike stix2."""
    processor = build_processor()
    processor.client.get_cpes.return_value = [build_record(f"{SERVER}:2019")]
    message = build_message(**{**VERSION_2019, "name": "SharePoint Server"})
    entity = message.stix_entity.model_copy(
        update={"id": "software--f53eae43-e45f-58e6-9d59-378f0a27de90"}
    )
    message = message.model_copy(update={"stix_entity": entity})

    software = one(processor.process(message), dict)

    assert software["id"] == "software--f53eae43-e45f-58e6-9d59-378f0a27de90"
    assert software["name"] == "SharePoint Server"


REFERENCES = [
    {"url": "https://third", "tags": ["Third Party Advisory"]},
    {"url": "https://list", "tags": ["Mailing List", "Third Party Advisory"]},
    {"url": "https://untagged"},
    {"url": "https://broken", "tags": ["Broken Link", "Exploit"]},
    {"url": "https://exploit", "tags": ["Exploit", "Third Party Advisory"]},
    {"url": "https://patch", "tags": ["Patch"]},
    {"url": "https://vendor", "tags": ["Release Notes", "Vendor Advisory"]},
    {"url": "https://patch", "tags": ["Patch"]},
]


@pytest.mark.parametrize(
    "limit, expected",
    [
        (
            10,
            ["https://vendor", "https://patch", "https://exploit"],
        ),
        (2, ["https://vendor", "https://patch"]),
        (0, []),
    ],
)
def test_only_the_most_useful_references_should_be_kept(limit, expected):
    processor = build_processor(max_references=limit)
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019"), references=REFERENCES)
    ]
    vulnerability = one(processor.process(build_message(**VERSION_2019)), Vulnerability)
    nvd, *others = [item.url for item in vulnerability.external_references]
    assert nvd == "https://nvd.nist.gov/vuln/detail/CVE-1"
    assert others == expected


@pytest.mark.parametrize(
    "source, expected",
    [
        ("security@apache.org", "security@apache.org"),
        ("af854a3a-2127-422b-91ae-364da2661108", "openwall.com"),
        (None, "openwall.com"),
    ],
)
def test_the_source_of_a_reference_should_be_readable(source, expected):
    processor = build_processor()
    reference = {"url": "http://www.openwall.com/lists/1", "source": source}
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019"), references=[reference])
    ]
    vulnerability = one(processor.process(build_message(**VERSION_2019)), Vulnerability)
    assert vulnerability.external_references[1].source_name == expected


def test_references_without_tag_should_be_used_when_there_is_nothing_better():
    processor = build_processor()
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", build_match(f"{SERVER}:2019"), references=REFERENCES[:4])
    ]
    vulnerability = one(processor.process(build_message(**VERSION_2019)), Vulnerability)
    urls = [item.url for item in vulnerability.external_references]
    assert urls[1:] == ["https://untagged"]


@pytest.mark.parametrize(
    "updates, expected", [(["rc1", "-"], ["id--"]), (["rc1"], ["id-rc1"])]
)
def test_a_release_candidate_should_only_be_a_fallback(updates, expected):
    processor = build_processor()
    processor.client.get_cpes.return_value = [
        build_record(
            f"{SERVER}:2019",
            cpeName=f"cpe:2.3:a:{SERVER}:2019:{update}:*:*:*:*:*:*",
            cpeNameId=f"id-{update}",
        )
        for update in updates
    ]
    software = one(processor.process(build_message(**VERSION_2019)), dict)
    urls = [item["url"] for item in software["x_opencti_external_references"]]
    assert [url.rsplit("/", 1)[1] for url in urls] == expected


def test_an_option_should_disable_the_courses_of_action(full_cve):
    processor = build_processor(create_courses_of_action=False)
    processor.client.get_cves_by_version.return_value = [full_cve]
    objects = processor.process(build_message(**VERSION_2019))
    assert not [item for item in objects if isinstance(item, CourseOfAction)]


def test_an_unknown_version_should_be_explained(sharepoint_records):
    processor = build_processor(create_note=True)
    processor.client.get_cpes.return_value = sharepoint_records[:2]
    processor.client.get_cves_by_product.return_value = [
        build_cve(
            "CVE-1",
            build_match(f"{SERVER}:*", versionEndExcluding="16.0.1"),
        )
    ]
    objects = processor.process(build_message(**NO_VERSION))

    description = one(objects, Relationship).description
    assert "version of the software is unknown" in description
    assert "No longer affected from: 16.0.1." in description
    assert "Versions known by NVD: 2019, 2016" in one(objects, Note).content
    assert not [item for item in objects if isinstance(item, dict)]


@pytest.mark.parametrize(
    "software, vulnerable, is_linked",
    [
        ("2013:sp2", "2013:sp1", False),
        ("2013:sp2", "2013:sp2", True),
        ("2013:sp2", "2013", True),  # any update
        ("2013", "2013:sp1", True),  # the update of the software is unknown
        ("2013:*:*:*:enterprise", "2013:*:*:*:foundation", False),
        ("2013:*:*:*:*:windows", "2013:*:*:*:*:linux", False),
        # Without version, or with a branch only, NVD is asked for all of them
        ("*:*:*:*:*:windows", "2013:*:*:*:*:linux", False),
        ("*:*:*:*:*:windows", "2013:*:*:*:*:windows", True),
    ],
)
def test_another_update_edition_or_platform_should_be_ignored(
    software, vulnerable, is_linked
):
    processor = build_processor()
    found = [build_cve("CVE-1", build_match(f"{SERVER}:{vulnerable}"))]
    processor.client.get_cves_by_version.return_value = found
    processor.client.get_cves_by_product.return_value = found
    cpe = build_match(f"{SERVER}:{software}")["criteria"]
    data = processor.collect(build_message(name="x", cpe=cpe))
    assert bool(data.cves) is is_linked


def test_a_fixed_service_pack_should_not_be_vulnerable():
    processor = build_processor()
    processor.client.get_cves_by_version.return_value = [
        build_cve(
            "CVE-1",
            build_match(f"{SERVER}:2013:sp1"),
            build_match(f"{SERVER}:2013:sp2", vulnerable=False),
        )
    ]
    cpe = build_match(f"{SERVER}:2013:sp2")["criteria"]
    assert not processor.collect(build_message(name="x", cpe=cpe)).cves


def test_nothing_found_should_give_no_object():
    # Otherwise OpenCTI shows that the software was enriched, with only an author
    assert build_processor().process(build_message(**VERSION_2019)) == []


@pytest.mark.parametrize(
    "others, expected",
    [
        ([["a:windows"], ["b:linux"]], "a:windows or b:linux"),  # two configurations
        ([["a:windows", "b:linux"]], "a:windows or b:linux"),  # one node
    ],
)
def test_the_alternatives_should_not_be_all_required(others, expected):
    processor = build_processor()
    processor.client.get_cves_by_version.return_value = [
        build_cve(
            "CVE-1",
            configurations=[
                {
                    "operator": "AND",
                    "nodes": [
                        # The other version is not required either
                        {
                            "cpeMatch": [
                                build_match(f"{SERVER}:2019"),
                                build_match(f"{SERVER}:2016"),
                            ]
                        },
                        {
                            "cpeMatch": [
                                build_match(name, vulnerable=False) for name in names
                            ]
                        },
                    ],
                }
                for names in others
            ],
        )
    ]
    objects = processor.process(build_message(**VERSION_2019))
    assert one(objects, Relationship).description.endswith(
        f"Only in combination with: {expected}."
    )


def test_the_required_products_should_be_the_ones_of_the_version_range():
    processor = build_processor()
    before_2020 = build_match(SERVER, versionEndExcluding="2020")
    since_2020 = build_match(SERVER, versionStartIncluding="2020")
    plugin = build_match("other:plugin", vulnerable=False)
    configurations = [
        {
            "operator": "AND",
            "nodes": [{"cpeMatch": [before_2020]}, {"cpeMatch": [plugin]}],
        },
        # The same CPE, without the plugin, but for other versions
        {"nodes": [{"cpeMatch": [since_2020]}]},
    ]
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", configurations=configurations)
    ]
    objects = processor.process(build_message(**VERSION_2019))
    assert "Only in combination with: other:plugin." in (
        one(objects, Relationship).description
    )


@pytest.mark.parametrize("is_tagged_first", [True, False])
def test_the_best_tags_of_a_duplicated_reference_should_be_kept(is_tagged_first):
    processor = build_processor()
    patch = [
        {"url": "https://patch", "source": "a", "tags": ["Patch"]},
        {"url": "https://patch", "source": "b"},
    ]
    exploit = {"url": "https://exploit", "source": "a", "tags": ["Exploit"]}
    processor.client.get_cves_by_version.return_value = [
        build_cve(
            "CVE-1",
            build_match(f"{SERVER}:2019"),
            references=[*(patch if is_tagged_first else patch[::-1]), exploit],
        )
    ]
    objects = processor.process(build_message(**VERSION_2019))
    references = one(objects, Vulnerability).external_references
    assert [(item.url, item.description) for item in references[1:]] == [
        ("https://patch", "Patch"),
        ("https://exploit", "Exploit"),
    ]


def test_several_required_products_should_be_joined():
    processor = build_processor()
    nodes = [[f"{SERVER}:2019"], ["a:windows", "b:linux"], ["c:plugin"]]
    processor.client.get_cves_by_version.return_value = [
        build_cve(
            "CVE-1",
            configurations=[
                {
                    "operator": "AND",
                    "nodes": [
                        {"cpeMatch": [build_match(name) for name in node]}
                        for node in nodes
                    ],
                }
            ],
        )
    ]
    objects = processor.process(build_message(**VERSION_2019))
    assert "Only in combination with: (a:windows or b:linux) and c:plugin." in (
        one(objects, Relationship).description
    )


def test_the_required_products_should_be_in_the_link():
    processor = build_processor()
    configuration = {
        "operator": "AND",
        "nodes": [
            {"cpeMatch": [build_match(f"{SERVER}:2019")]},
            {"cpeMatch": [build_match("other:plugin:1", vulnerable=False)]},
        ],
    }
    processor.client.get_cves_by_version.return_value = [
        build_cve("CVE-1", configurations=[configuration])
    ]
    objects = processor.process(build_message(**VERSION_2019))
    assert "Only in combination with: other:plugin." in (
        one(objects, Relationship).description
    )


def test_a_software_without_vulnerability_should_still_get_a_note():
    processor = build_processor(create_note=True)
    objects = processor.process(build_message(**VERSION_2019))
    assert "**Found:** 0" in one(objects, Note).content
    assert not [item for item in objects if isinstance(item, Vulnerability)]


def test_the_result_should_be_the_same_on_every_run(full_cve):
    processor = build_processor()
    processor.client.get_cves_by_version.return_value = [full_cve]
    message = build_message(**VERSION_2019)
    first, second = processor.process(message), processor.process(message)
    assert [item.id for item in first] == [item.id for item in second]
    assert len({item.id for item in first}) == len(first)


@pytest.mark.parametrize(
    "matches, expected",
    [
        (  # versions already in a range, and twice the same one
            [
                build_match("v:p:*", versionEndIncluding="4.56"),
                build_match("v:p:3.13"),
                build_match("v:p:4.57"),
                build_match("v:p:4.57"),
            ],
            "v:p <= 4.56; 4.57.",
        ),
        (  # the range of an edition does not cover the versions of the others
            [
                build_match("v:p:*:*:*:*:subscription", versionEndExcluding="16.0"),
                build_match("v:p:15.0"),
            ],
            "v:p < 16.0 (edition: subscription); 15.0. No longer affected from: 16.0.",
        ),
        (  # too many versions: the latest ones
            [build_match(f"v:p:1.{minor}") for minor in range(1, 13)],
            "v:p 1.12; 1.11; 1.10; 1.9; 1.8; 1.7; 1.6; 1.5; 1.4; 1.3; ... (2 more).",
        ),
        (  # a range does not cover the versions of another product
            [build_match("v:p:*", versionEndExcluding="2"), build_match("v:q:1")],
            "v:p < 2; v:q 1. No longer affected from: 2.",
        ),
    ],
)
def test_the_affected_versions_should_be_short(matches, expected):
    processor = build_processor()
    target = Target(
        cpes=[Cpe.parse("cpe:2.3:a:v:p"), Cpe.parse("cpe:2.3:a:v:q")],
        version=None,
        origin="family",
    )
    data = SoftwareData(
        target=target, cves=[build_cve("CVE-1", *matches)], total_cves=1
    )
    objects = processor.transform(data, build_message(name="v"))
    description = one(objects, Relationship).description
    assert description.endswith(f"Affected according to NVD: {expected}")


# ---------------------------------------------------------------------------
# Incomplete version
# ---------------------------------------------------------------------------

HTTPD = "apache:http_server"
HTTPD_RECORDS = [
    build_record(f"{HTTPD}:{version}")
    for version in ("2.2.34", "2.4.1", "2.4.49", "2.4.62", "2.40.1")
]
HTTPD_CVES = [
    build_cve("CVE-EXACT", build_match(f"{HTTPD}:2.4.49")),
    build_cve("CVE-BEFORE", build_match(f"{HTTPD}:*", versionEndExcluding="2.4.60")),
    build_cve("CVE-SINCE", build_match(f"{HTTPD}:*", versionStartIncluding="2.4.50")),
    build_cve("CVE-OLD", build_match(f"{HTTPD}:*", versionEndIncluding="2.2.34")),
    build_cve("CVE-OLD-EXACT", build_match(f"{HTTPD}:2.2.34")),
    build_cve("CVE-NEW", build_match(f"{HTTPD}:*", versionStartIncluding="2.5.0")),
    build_cve("CVE-PLATFORM", build_match(f"{HTTPD}:2.4.49", vulnerable=False)),
    build_cve("CVE-ALL", build_match(f"{HTTPD}:*")),
    # NVD does not return these ones for a precise version
    build_cve("CVE-UNSPECIFIED", build_match(f"{HTTPD}:-")),
]
IN_BRANCH = {"CVE-EXACT", "CVE-BEFORE", "CVE-SINCE", "CVE-ALL"}


def build_httpd_processor(**nvd):
    processor = build_processor(**nvd)
    processor.client.get_cpes.side_effect = lambda match_string: [
        record
        for record in HTTPD_RECORDS
        if record.cpe_name.startswith(match_string.removesuffix(ALL))
        and (not match_string.endswith(ALL) or record.cpe_name == match_string)
    ]
    processor.client.search_cpes.return_value = [
        record.model_copy(
            update={
                "titles": [
                    CpeTitle(title="Apache Software Foundation HTTP Server", lang="en")
                ]
            }
        )
        for record in HTTPD_RECORDS
    ]
    processor.client.get_cves_by_product.return_value = HTTPD_CVES
    return processor


@pytest.mark.parametrize(
    "software",
    [
        {"name": "x", "cpe": f"cpe:2.3:a:{HTTPD}:2.4{ALL}"},
        {"name": "x", "cpe": f"cpe:2.3:a:{HTTPD}:*{ALL}", "version": "2.4"},
        {"name": "HTTP Server", "vendor": "Apache", "version": "2.4"},
        {"name": "HTTP Server 2.4", "vendor": "Apache"},
    ],
)
def test_an_incomplete_version_should_give_the_whole_branch(software):
    processor = build_httpd_processor()
    data = processor.collect(build_message(**software))
    assert data.target.branch_versions == ["2.4.1", "2.4.49", "2.4.62"]
    assert {cve.id for cve in data.cves} == IN_BRANCH
    assert data.unbounded_count == 1
    processor.client.get_cves_by_version.assert_not_called()


@pytest.mark.parametrize("version", ["2.4.49", "2.4.49.77", "2.4.70", "3"])
def test_other_versions_should_be_searched_exactly(version):
    processor = build_httpd_processor()
    data = processor.collect(
        build_message(name="x", cpe=f"cpe:2.3:a:{HTTPD}:{version}{ALL}")
    )
    assert data.target.versions == [version]
    processor.client.get_cves_by_version.assert_called_once()
    processor.client.get_cves_by_product.assert_not_called()


def test_an_incomplete_version_should_be_explained():
    processor = build_httpd_processor(create_note=True)
    objects = processor.process(
        build_message(name="x", cpe=f"cpe:2.3:a:{HTTPD}:2.4{ALL}")
    )
    links = [item for item in objects if isinstance(item, Relationship)]
    assert len(links) == len(IN_BRANCH)
    assert all("is incomplete (2.4)" in link.description for link in links)
    content = one(objects, Note).content
    assert "- **Version:** 2.4 (incomplete)" in content
    assert "Versions known by NVD: 2.4.62, 2.4.49, 2.4.1" in content
    # The references of the other versions are not the ones of the software
    assert not [item for item in objects if isinstance(item, dict)]


def test_the_unbounded_vulnerabilities_can_be_ignored_for_a_branch():
    processor = build_httpd_processor(include_unbounded_matches=False)
    data = processor.collect(build_message(name="x", cpe=f"cpe:2.3:a:{HTTPD}:2.4{ALL}"))
    assert {cve.id for cve in data.cves} == IN_BRANCH - {"CVE-ALL"}


# ---------------------------------------------------------------------------
# Warnings shown in OpenCTI
# ---------------------------------------------------------------------------


@pytest.mark.parametrize(
    "version, expected",
    [
        (":2.4.49", []),
        (
            ":2.4",
            [
                "the version is incomplete (2.4), all the 2.4.x versions were searched",
            ],
        ),
        (":*", ["the version is unknown, all the versions were searched"]),
    ],
)
def test_a_wider_search_should_give_a_warning(version, expected):
    processor = build_httpd_processor()
    processor.collect(build_message(name="x", cpe=f"cpe:2.3:a:{HTTPD}{version}{ALL}"))
    assert processor.warnings == expected


@pytest.mark.parametrize(
    "max_products, expected",
    [(1, "2 products were ignored"), (2, "1 product was ignored"), (3, None)],
)
def test_ignored_products_should_give_a_warning(
    sharepoint_records, max_products, expected
):
    processor = build_processor(max_products=max_products)
    processor.client.search_cpes.return_value = sharepoint_records
    processor.collect(build_message(name="Microsoft SharePoint"))
    limit = f" (NVD_SOFTWARE_MAX_PRODUCTS: {max_products})"
    assert processor.warnings[1:] == ([expected + limit] if expected else [])


def test_a_period_should_give_a_warning():
    processor = build_processor(modified_within_days=30)
    processor.collect(build_message(**VERSION_2019))
    assert processor.warnings == [
        "only the vulnerabilities published or modified in the last 30 days were "
        "searched (NVD_SOFTWARE_MODIFIED_WITHIN_DAYS, 0 for all of them)"
    ]


def test_ignored_vulnerabilities_should_give_a_warning():
    processor = build_processor(max_vulnerabilities=1)
    processor.client.get_cves_by_version.return_value = [
        build_cve(f"CVE-{number}", build_match(f"{SERVER}:2019")) for number in range(3)
    ]
    processor.collect(build_message(**VERSION_2019))
    assert processor.warnings == [
        "only 1 of the 3 vulnerabilities were imported (NVD_SOFTWARE_MAX_VULNERABILITIES: 1)"
    ]
