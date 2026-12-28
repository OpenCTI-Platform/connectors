import json
import sys
from pathlib import Path

import pytest

sys.path.append(str((Path(__file__).resolve().parent.parent / "src")))

from unittest.mock import MagicMock

from tenable_vuln_management.converter_to_stix import (
    ConverterToStix,
    tlp_marking_definition_handler,
)
from tenable_vuln_management.models.opencti import (
    DomainName,
    HasRelationship,
    System,
    Vulnerability,
)
from tenable_vuln_management.models.tenable import Asset, Plugin, VulnerabilityFinding

BASE_DIR = Path(__file__).parent
RESPONSE_FILE = BASE_DIR / "resources" / "tenable_api_response.json"


def load_responses():
    # Load the JSON file
    with open(RESPONSE_FILE, "r") as file:
        responses = json.load(file)
    return responses


@pytest.fixture
def mock_helper():
    return MagicMock()


@pytest.fixture
def mock_config():
    return MagicMock()


@pytest.fixture
def fake_asset():
    return Asset.model_validate_json("""
        {
        "device_type": "general-purpose",
        "fqdn": "sharepoint2016.target.example.com",
        "hostname": "sharepoint2016",
        "uuid": "53ed0fa2-ccd5-4d2e-92ee-c072635889e3",
        "ipv4": "203.0.113.71",
        "ipv6": "2001:db8:199e:6fb9:2edd:67f0:3f30:c7",
        "mac_address": "00:50:56:a6:22:93",
        "operating_system": [
            "Microsoft Windows Server 2016 Standard"
        ],
        "network_id": "00000000-0000-0000-0000-000000000000",
        "tracked": true,
        "last_scan_target": "192.0.0.1"
        }
        """)


@pytest.fixture
def fake_plugin():
    return Plugin.model_validate_json("""
        {
          "bid": [
            156641
          ],
          "checks_for_default_account": false,
          "checks_for_malware": false,
          "cpe": [
            "cpe:/a:microsoft:sharepoint_server"
          ],
          "cvss3_base_score": 8.8,
          "cvss3_temporal_score": 7.7,
          "cvss3_temporal_vector": {
            "exploitability": "Unproven",
            "remediation_level": "Official Fix",
            "report_confidence": "Confirmed",
            "raw": "E:U/RL:O/RC:C"
          },
          "cvss3_vector": {
            "access_complexity": "Low",
            "access_vector": "Network",
            "availability_impact": "High",
            "confidentiality_impact": "High",
            "integrity_impact": "High",
            "raw": "AV:N/AC:L/PR:N/UI:R/S:U/C:H/I:H/A:H"
          },
          "cvss_base_score": 9,
          "cvss_temporal_score": 6.7,
          "cvss_temporal_vector": {
            "exploitability": "Unproven",
            "remediation_level": "Official Fix",
            "report_confidence": "Confirmed",
            "raw": "E:U/RL:OF/RC:C"
          },
          "cvss_vector": {
            "access_complexity": "Low",
            "access_vector": "Network",
            "authentication": "Single",
            "availability_impact": "Complete",
            "confidentiality_impact": "Complete",
            "integrity_impact": "Complete",
            "raw": "AV:N/AC:L/Au:S/C:C/I:C/A:C"
          },
          "description": "The Microsoft SharePoint Server 2013 installation on the remote host is missing security updates. It is, therefore, affected by a remote code execution vulnerability. An attacker can exploit this to bypass authentication and execute unauthorized arbitrary commands. (CVE-2022-21837, CVE-2022-21840, CVE-2022-21842)",
          "exploit_available": false,
          "exploit_framework_canvas": false,
          "exploit_framework_core": false,
          "exploit_framework_d2_elliot": false,
          "exploit_framework_exploithub": false,
          "exploit_framework_metasploit": false,
          "exploitability_ease": "No known exploits are available",
          "exploited_by_malware": false,
          "exploited_by_nessus": false,
          "family": "Windows : Microsoft Bulletins",
          "family_id": 41,
          "has_patch": true,
          "has_workaround": false,
          "id": 156641,
          "in_the_news": false,
          "ms_bulletin": [
            "5002113"
          ],
          "name": "Security Updates for Microsoft SharePoint Server 2016 (January 2022)",
          "patch_publication_date": "2022-01-11T00:00:00Z",
          "modification_date": "2022-05-06T00:00:00Z",
          "publication_date": "2022-01-12T00:00:00Z",
          "risk_factor": "high",
          "see_also": [
            "https://support.microsoft.com/en-us/help/5002113"
          ],
          "solution": "Microsoft has released security update KB5002113 to address this issue.",
          "stig_severity": "I",
          "synopsis": "The Microsoft SharePoint Server 2016 installation on the remote host is missing security updates.",
          "unsupported_by_vendor": false,
          "version": "1.6",
          "vuln_publication_date": "2022-01-11T00:00:00Z",
          "xrefs": [
            {
              "type": "CVE",
              "id": "2022-21837"
            },
            {
              "type": "CVE",
              "id": "2022-21840"
            },
            {
              "type": "CVE",
              "id": "2022-21842"
            },
            {
              "type": "IAVA",
              "id": "2022-A-0007-S"
            },
            {
              "type": "MSFT",
              "id": "MS22-5002113"
            },
            {
              "type": "MSKB",
              "id": "5002113"
            }
          ],
          "vpr": {
            "score": 6.7,
            "drivers": {
              "age_of_vuln": {
                "lower_bound": 731
              },
              "exploit_code_maturity": "UNPROVEN",
              "cvss_impact_score_predicted": false,
              "cvss3_impact_score": 5.9,
              "threat_intensity_last28": "VERY_LOW",
              "threat_sources_last28": [
                "No recorded events"
              ],
              "product_coverage": "LOW"
            },
            "updated": "2024-02-04T06:03:56Z"
          },
          "cve": [
            "CVE-2022-21837",
            "CVE-2022-21840",
            "CVE-2022-21842"
          ],
          "type": "local"
        }
    """)


@pytest.fixture
def fake_vuln_finding():
    return VulnerabilityFinding.model_validate_json("""{
            "asset": {
              "device_type": "hypervisor",
              "fqdn": "vcsa8.target.example.com",
              "hostname": "vcsa8.target.example.com",
              "uuid": "1babf006-b1f0-4dee-86a1-7a55888336c3",
              "ipv4": "192.0.2.246",
              "operating_system": [
                "VMware vCenter Server 8.0.0 build-20037386"
              ],
              "network_id": "00000000-0000-0000-0000-000000000000",
              "tracked": true,
              "last_scan_target": "192.0.0.1"
            },
            "output": "The following pages do not set a Content-Security-Policy frame-ancestors response header or set a permissive policy:  - https://vcsa8.target.example.com/  - https://vcsa8.target.example.com/ui/",
            "plugin": {
              "bid": [
                50344
              ],
              "checks_for_default_account": false,
              "checks_for_malware": false,
              "cpe": [],
              "description": "The remote web server in some responses sets a permissive Content-Security-Policy (CSP) frame-ancestors response header or does not set one at all.The CSP frame-ancestors header has been proposed by the W3C Web Application Security Working Group as a way to mitigate cross-site scripting and clickjacking attacks.",
              "exploit_available": false,
              "exploit_framework_canvas": false,
              "exploit_framework_core": false,
              "exploit_framework_d2_elliot": false,
              "exploit_framework_exploithub": false,
              "exploit_framework_metasploit": false,
              "exploited_by_malware": false,
              "exploited_by_nessus": false,
              "family": "CGI abuses",
              "family_id": 3,
              "has_patch": false,
              "has_workaround": false,
              "id": 50344,
              "in_the_news": false,
              "name": "Missing or Permissive Content-Security-Policy frame-ancestors HTTP Response Header",
              "modification_date": "2021-01-19T00:00:00Z",
              "publication_date": "2010-10-26T00:00:00Z",
              "risk_factor": "info",
              "see_also": [
                "http://www.nessus.org/u?55aa8f57",
                "http://www.nessus.org/u?07cc2a06",
                "https://content-security-policy.com/",
                "https://www.w3.org/TR/CSP2/"
              ],
              "solution": "Set a non-permissive Content-Security-Policy frame-ancestors header for all requested resources.",
              "synopsis": "The remote web server does not take steps to mitigate a class of web application vulnerabilities.",
              "unsupported_by_vendor": false,
              "version": "1.6",
              "xrefs": [],
              "type": "remote"
            },
            "port": {
              "port": 443,
              "protocol": "TCP",
              "service": "www"
            },
            "scan": {
              "schedule_uuid": "16cf08d3-3f94-79f4-8038-996376eabd4f186741fe15533e70",
              "started_at": "2023-05-03T14:13:56.983Z",
              "uuid": "e86252a3-8dc0-43b6-8ddd-afb219d040ed",
              "target": "192.0.0.1"
            },
            "severity": "info",
            "severity_id": 0,
            "severity_default_id": 0,
            "severity_modification_type": "NONE",
            "first_found": "2022-11-08T06:12:27.940Z",
            "last_found": "2023-05-04T09:39:26.415Z",
            "state": "OPEN",
            "indexed": "2023-05-04T09:44:55.673359Z",
            "source": "NESSUS"
          }
          """)


def test_tlp_marking_definition_handler_should_fails_with_unsupported_TLP():
    # GIVEN: An invalid TLP marking definition
    invalid_marking = "TLP:BLUE"

    # WHEN/THEN: We expect a ValueError when calling the function
    with pytest.raises(ValueError) as exc_info:
        tlp_marking_definition_handler(invalid_marking)

    # Assert that the exception message is as expected
    assert "Unsupported TLP" in str(exc_info.value)


def test_converter_to_stix_make_author(mock_helper, mock_config):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )
    # When calling make_author
    author = converter_to_stix._make_author()
    # Then a valid Author should be returned and assigned to converter attribute
    assert converter_to_stix.author == author


def test_converter_to_stix_make_system(mock_helper, mock_config, fake_asset):
    # Given a converter to stix instance
    # and a valid asset instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )
    asset = fake_asset
    # When calling make_system
    system = converter_to_stix._make_system(asset=asset)
    # Then a valid System should be returned
    assert system.name == "sharepoint2016"


def test_converter_to_stix_make_mac_address(mock_helper, mock_config, fake_asset):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # Case 1: Asset with a valid MAC address
    asset_with_mac = fake_asset
    mac_address = converter_to_stix._make_mac_address(asset_with_mac)

    # Then it should return a valid MACAddress object
    assert mac_address.value == "00:50:56:a6:22:93"

    # Case 2: Asset without a MAC address
    asset_without_mac = fake_asset.model_copy(update={"mac_address": None})
    mac_address_none = converter_to_stix._make_mac_address(asset_without_mac)

    # Then it should return None
    assert mac_address_none is None


@pytest.mark.parametrize(
    "version, expected_value",
    [
        pytest.param("v4", "203.0.113.71", id="ipv4"),
        pytest.param("v6", "2001:db8:199e:6fb9:2edd:67f0:3f30:c7", id="ipv6"),
    ],
)
def test_converter_to_stix_make_ip_address(
    mock_helper, mock_config, fake_asset, version, expected_value
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling _make_ip_address with the asset IP address
    ip_address = converter_to_stix._make_ip_address(
        asset=fake_asset, value=expected_value, version=version
    )

    # Then a valid IPAddress object should be returned, linked to the MAC address
    assert ip_address.version == version
    assert ip_address.value == expected_value
    assert len(ip_address.resolves_to_mac_addresses) == 1


def test_converter_to_stix_make_ip_address_without_mac_address(
    mock_helper, mock_config, fake_asset
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # And an asset without MAC address
    asset_without_mac = fake_asset.model_copy(update={"mac_address": None})

    # When calling _make_ip_address
    ip_address = converter_to_stix._make_ip_address(
        asset=asset_without_mac, value=asset_without_mac.ipv4, version="v4"
    )

    # Then the IPAddress does not resolve to any MAC address
    assert ip_address.resolves_to_mac_addresses is None


@pytest.mark.parametrize("version", ["v4", "v6"])
@pytest.mark.parametrize("value", [None, ""])
def test_converter_to_stix_make_ip_address_with_no_value(
    mock_helper, mock_config, fake_asset, version, value
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling _make_ip_address without IP address value (e.g. IPv6-only host)
    ip_address = converter_to_stix._make_ip_address(
        asset=fake_asset, value=value, version=version
    )

    # Then it should return None
    assert ip_address is None


def test_converter_to_stix_make_hostname(mock_helper, mock_config, fake_asset):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )
    asset = fake_asset

    # When calling make_hostname
    hostname = converter_to_stix._make_hostname(asset=asset)

    # Then a valid Hostname object should be returned
    assert hostname.value == "sharepoint2016"


def test_converter_to_stix_make_operating_systems(mock_helper, mock_config, fake_asset):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )
    asset = fake_asset

    # When calling make_operating_systems
    operating_systems = converter_to_stix.make_operating_systems(asset=asset)

    # Then a list of OperatingSystem objects should be returned
    assert operating_systems[0].name == "Microsoft Windows Server 2016 Standard"


@pytest.mark.parametrize(
    "domain_value, is_domain_name_created, expected_value",
    [
        (
            "sharepoint2016.target.example.com",
            True,
            "sharepoint2016.target.example.com",
        ),
        (None, False, None),
        ("test..com", False, None),
        ("test_domain.com", False, None),
    ],
)
def test_converter_to_stix_make_domain_name(
    mock_helper,
    mock_config,
    fake_asset,
    domain_value,
    is_domain_name_created,
    expected_value,
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling _make_domain_name
    asset_without_fqdn = fake_asset.model_copy(update={"fqdn": domain_value})
    domain_name = converter_to_stix._make_domain_name(asset_without_fqdn)

    # Then it should return a valid DomainName object or None
    assert isinstance(domain_name, DomainName) == is_domain_name_created
    if domain_name:
        assert domain_name.value == expected_value
        assert len(domain_name.resolves_to_ips) == 2


def test_converter_to_stix_make_targeted_software_s(
    mock_helper, mock_config, fake_plugin
):
    # Given a converter to stix instance and a fake plugin
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling _make_targeted_software_s
    targeted_software = converter_to_stix._make_targeted_software_s(plugin=fake_plugin)

    # Then it should return a list of Software objects with extracted information from CPE Uri
    assert len(targeted_software) == 1
    software = targeted_software[0]
    assert software.name == "sharepoint_server"
    assert software.vendor == "microsoft"
    assert software.cpe == "cpe:/a:microsoft:sharepoint_server"


def test_unhandled_cpe_uri_are_skipped(mock_helper, mock_config, fake_plugin):
    # Test added in the same time than a fix for the issue
    # https://github.com/OpenCTI-Platform/connectors/issues/3473
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )
    # And a fake plugin with unhandled CPE URI
    fake_plugin = fake_plugin.model_copy(
        update={"cpe": ["p-cpe:/a:unhandled:unhandled"]}
    )

    # When calling _make_targeted_software_s
    targeted_software = converter_to_stix._make_targeted_software_s(plugin=fake_plugin)

    # Then the result should contain no software objects
    assert len(targeted_software) == 0
    # and nothing raised error...


def test_converter_to_stix_make_vulnerabilities(mock_helper, mock_config, fake_plugin):
    # Given a converter to stix instance and a fake plugin instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling _make_vulnerabilities
    vulnerabilities = converter_to_stix._make_vulnerabilities(plugin=fake_plugin)

    # Then it should return a list of Vulnerability objects
    assert len(vulnerabilities) == 3  # Three CVEs in the plugin
    # with the CVE name as Vulnerability name
    vulnerability = vulnerabilities[0]
    assert vulnerability.name == "CVE-2022-21837"


def test_converter_to_stix_process_asset(mock_helper, mock_config, fake_asset):
    # Given a converter to stix instance and a fake asset
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling process_asset
    result = converter_to_stix.process_asset(asset=fake_asset)

    # Validate the system object
    assert result["system"].name == "sharepoint2016"
    # Validate observables
    assert (
        len(result["observables"]) == 6
    )  # ipv4, hostname, mac, ipv6, domain_name, operating_system
    # Validate relationships
    assert len(result["relationships"]) == 6


def test_converter_to_stix_process_plugin(mock_helper, mock_config, fake_plugin):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling process_plugin
    result = converter_to_stix.process_plugin(plugin=fake_plugin)

    # Then the result should contain vulnerabilities, software, and relationships
    # Validate vulnerabilities
    assert len(result["vulnerabilities"]) == 3  # Three CVEs in the plugin
    # Validate software objects
    assert len(result["software_s"]) == 1  # One software from the plugin's CPE
    # Validate relationships between vulnerabilities and software
    assert len(result["relationships"]) == 3


def test_converter_to_stix_process_vuln_finding(
    mock_helper, mock_config, fake_vuln_finding
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # When calling process_vuln_findings
    result = converter_to_stix.process_vuln_finding(vuln_finding=fake_vuln_finding)

    # Then the result contains 1 system
    systems = [item for item in result if isinstance(item, System)]
    assert len(systems) == 1

    # & the result contains 1 vulnerability (proper to the given fake data)
    vulnerabilities = [item for item in result if isinstance(item, Vulnerability)]
    assert len(vulnerabilities) == 1

    # &the System and the Vulnerability are linked with a Has Relationship
    has_relationships = [item for item in result if isinstance(item, HasRelationship)]
    assert (
        len(has_relationships) == 1
    )  # Note: OK because there is no cpe uris in the fake plugin used

    assert (
        has_relationships[0].source_ref == systems[0].id
        and has_relationships[0].target_ref == vulnerabilities[0].id
    )


def test_converter_to_stix_make_operating_systems_with_none(
    mock_helper, mock_config, fake_asset
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # And an asset without operating_system (e.g. network device, bare IP host)
    asset_without_os = fake_asset.model_copy(update={"operating_system": None})

    # When calling make_operating_systems
    operating_systems = converter_to_stix.make_operating_systems(asset=asset_without_os)

    # Then it should return an empty list
    assert operating_systems == []


def test_converter_to_stix_process_asset_without_operating_system(
    mock_helper, mock_config, fake_asset
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # And an asset without operating_system
    asset_without_os = fake_asset.model_copy(update={"operating_system": None})

    # When calling process_asset
    result = converter_to_stix.process_asset(asset=asset_without_os)

    # Then the system object should still be created
    assert result["system"].name == "sharepoint2016"
    # Observables should not include operating_system
    assert (
        len(result["observables"]) == 5
    )  # ipv4, hostname, mac, ipv6, domain_name (no operating_system)
    # Relationships should match observables count
    assert len(result["relationships"]) == 5


@pytest.mark.parametrize(
    "ipv6, expected_resolves_to_ips_count",
    [
        pytest.param("2001:db8:199e:6fb9:2edd:67f0:3f30:c7", 1, id="ipv6_only"),
        pytest.param(None, None, id="no_ip"),
    ],
)
def test_converter_to_stix_make_domain_name_without_ipv4(
    mock_helper, mock_config, fake_asset, ipv6, expected_resolves_to_ips_count
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # And an asset with a FQDN but without IPv4 address
    asset_without_ipv4 = fake_asset.model_copy(update={"ipv4": None, "ipv6": ipv6})

    # When calling _make_domain_name
    domain_name = converter_to_stix._make_domain_name(asset_without_ipv4)

    # Then the DomainName only resolves to the available IP addresses
    assert isinstance(domain_name, DomainName)
    if expected_resolves_to_ips_count is None:
        assert domain_name.resolves_to_ips is None
    else:
        assert len(domain_name.resolves_to_ips) == expected_resolves_to_ips_count
    # And it can be converted to a STIX object
    _ = domain_name.to_stix2_object()


def test_converter_to_stix_process_asset_without_ipv4(
    mock_helper, mock_config, fake_asset
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # And an asset without IPv4 address
    asset_without_ipv4 = fake_asset.model_copy(update={"ipv4": None})

    # When calling process_asset
    result = converter_to_stix.process_asset(asset=asset_without_ipv4)

    # Then the system object should still be created
    assert result["system"].name == "sharepoint2016"
    # Observables should not include an IPv4 address
    assert (
        len(result["observables"]) == 5
    )  # hostname, mac, ipv6, domain_name, operating_system (no ipv4)
    # Relationships should match observables count
    assert len(result["relationships"]) == 5


def test_converter_to_stix_process_vuln_finding_with_scan_uuid_only_and_no_ipv4(
    mock_helper, mock_config, fake_vuln_finding
):
    # Given a converter to stix instance
    converter_to_stix = ConverterToStix(
        helper=mock_helper, config=mock_config, default_marking="TLP:CLEAR"
    )

    # And a finding whose scan holds only its uuid and whose asset has no IPv4
    vuln_finding = VulnerabilityFinding.model_validate(
        {
            **fake_vuln_finding.model_dump(),
            "asset": {**fake_vuln_finding.asset.model_dump(), "ipv4": None},
            "scan": {"uuid": fake_vuln_finding.scan.uuid},
        }
    )

    # When calling process_vuln_finding
    result = converter_to_stix.process_vuln_finding(vuln_finding=vuln_finding)

    # Then the System and the Vulnerability are still created and linked
    systems = [item for item in result if isinstance(item, System)]
    vulnerabilities = [item for item in result if isinstance(item, Vulnerability)]
    has_relationships = [item for item in result if isinstance(item, HasRelationship)]
    assert len(systems) == 1
    assert len(vulnerabilities) == 1
    assert len(has_relationships) == 1
    # And every object can be converted to a STIX object
    _ = [item.to_stix2_object() for item in result]
