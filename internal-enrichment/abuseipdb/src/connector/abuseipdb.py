from copy import deepcopy
from datetime import timezone
from typing import Dict

import requests
import stix2
from connectors_sdk import InternalEnrichmentConnector
from dateutil.parser import parse
from pycti import (
    STIX_EXT_OCTI_SCO,
    Identity,
    Location,
    OpenCTIConnectorHelper,
    OpenCTIStix2,
    StixCoreRelationship,
    StixSightingRelationship,
)
from src.connector.models import ConfigLoader


class ConnectorAbuseIPDB:
    def __init__(self, config: ConfigLoader, helper: OpenCTIConnectorHelper):
        # Instantiate the connector helper from config
        self.config = config
        self.helper = helper
        self.whitelist_label = self.helper.api.label.read_or_create_unchecked(
            value="whitelist", color="#4caf50"
        )
        if self.whitelist_label is None:
            raise ValueError(
                "The whitelist label could not be created. If your connector does not have the permission to create labels, please create it manually before launching"
            )
        self.author = stix2.Identity(
            id=Identity.generate_id("AbuseIPDB", "organization"),
            name="AbuseIPDB",
            identity_class="organization",
        )

    @staticmethod
    def _build_country(code: str) -> stix2.Location:
        return stix2.Location(
            id=Location.generate_id(code, "Country"),
            name=code,
            country=code,
            custom_properties={
                "x_opencti_location_type": "Country",
                "x_opencti_aliases": [code],
            },
        )

    @staticmethod
    def extract_abuse_ipdb_category(category_number):
        # Reference: https://www.abuseipdb.com/categories
        mapping = {
            "3": "Fraud Orders",
            "4": "DDOS Attack",
            "5": "FTP Brute-Force",
            "6": "Ping of Death",
            "7": "Phishing",
            "8": "Fraud VOIP",
            "9": "Open Proxy",
            "10": "Web Spam",
            "11": "Email Spam",
            "12": "Blog Spam",
            "13": "VPN IP",
            "14": "Port Scan",
            "15": "Hacking",
            "16": "SQL Injection",
            "17": "Spoofing",
            "18": "Brute Force",
            "19": "Bad Web Bot",
            "20": "Exploited Host",
            "21": "Web App Attack",
            "22": "SSH",
            "23": "IoT Targeted",
        }
        return mapping.get(str(category_number), "unknown category")

    def _process_message(self, data: Dict) -> str:
        original_stix_objects = deepcopy(data["stix_objects"])
        try:
            self._enrich(data)
        except Exception:
            # A playbook waits for one bundle, even when the enrichment fails.
            # Then pycti gets the error and reports it to OpenCTI.
            if not data.get("event_type"):
                self.helper.send_stix2_bundle(
                    self.helper.stix2_create_bundle(original_stix_objects)
                )
            raise
        serialized_bundle = self.helper.stix2_create_bundle(data["stix_objects"])
        self.helper.send_stix2_bundle(serialized_bundle)
        return "IP found in AbuseIPDB, knowledge attached."

    def _enrich(self, data: Dict) -> None:
        opencti_entity = data["enrichment_entity"]

        # Extract TLP
        tlp_levels = [
            marking_definition["definition"]
            for marking_definition in opencti_entity.get("objectMarking", [])
            if marking_definition["definition_type"] == "TLP"
        ]

        if not InternalEnrichmentConnector.is_entity_tlp_allowed(
            tlp_levels, self.config.abuseipdb.max_tlp
        ):
            raise ValueError(
                "Do not send any data, TLP of the observable is greater than MAX TLP"
            )

        stix_objects = data["stix_objects"]
        stix_entity = data["stix_entity"]
        # Extract IP from entity data
        url = "https://api.abuseipdb.com/api/v2/check"
        headers = {
            "Accept": "application/json",
            "Content-Type": "application/x-www-form-urlencoded",
            "Key": "%s" % self.config.abuseipdb.api_key.get_secret_value(),
        }
        params = {
            "maxAgeInDays": 365,
            "verbose": "True",
            "ipAddress": stix_entity["value"],
        }
        r = requests.get(url, headers=headers, params=params)
        r.raise_for_status()
        data = r.json()
        data = data["data"]

        # A playbook can hand over objects already produced by an earlier step:
        # never append an id twice.
        seen_ids = {obj["id"] for obj in stix_objects if "id" in obj}

        def add_object(obj) -> None:
            if obj["id"] not in seen_ids:
                seen_ids.add(obj["id"])
                stix_objects.append(obj)

        locations = {}
        if data["isWhitelisted"]:
            OpenCTIStix2.put_attribute_in_extension(
                stix_entity, STIX_EXT_OCTI_SCO, "score", data["abuseConfidenceScore"]
            )
            # External references
            OpenCTIStix2.put_attribute_in_extension(
                stix_entity,
                STIX_EXT_OCTI_SCO,
                "external_references",
                {
                    "source_name": "AbuseIPDB (whitelist)",
                    "url": "https://www.abuseipdb.com/check/"
                    + opencti_entity["observable_value"],
                    "description": "This IP address is from within our whitelist.",
                },
                True,
            )
            OpenCTIStix2.put_attribute_in_extension(
                stix_entity,
                STIX_EXT_OCTI_SCO,
                "labels",
                self.whitelist_label["value"],
                True,
            )
        elif len(data["reports"]) > 0:
            OpenCTIStix2.put_attribute_in_extension(
                stix_entity, STIX_EXT_OCTI_SCO, "score", data["abuseConfidenceScore"]
            )
            found = []
            cl = {}
            for report in data["reports"]:
                for category in report["categories"]:
                    if category not in found:
                        found.append(category)
                        category_text = self.extract_abuse_ipdb_category(category)
                        OpenCTIStix2.put_attribute_in_extension(
                            stix_entity,
                            STIX_EXT_OCTI_SCO,
                            "labels",
                            category_text,
                            True,
                        )

                country_code = report.get("reporterCountryCode")
                if not country_code:
                    continue
                reported_at = parse(report["reportedAt"])
                if reported_at.tzinfo is None:
                    reported_at = reported_at.replace(tzinfo=timezone.utc)
                reported_at = reported_at.astimezone(timezone.utc)
                if country_code in cl:
                    cl[country_code]["count"] += 1
                    cl[country_code]["firstseen"] = min(
                        cl[country_code]["firstseen"], reported_at
                    )
                    cl[country_code]["lastseen"] = max(
                        cl[country_code]["lastseen"], reported_at
                    )
                else:
                    cl[country_code] = {
                        "count": 1,
                        "firstseen": reported_at,
                        "lastseen": reported_at,
                    }

            for ckey in sorted(cl.keys()):
                country_location = locations.get(ckey)
                if country_location is None:
                    country_location = self._build_country(ckey)
                    locations[ckey] = country_location
                    add_object(country_location)
                sighting = stix2.Sighting(
                    id=StixSightingRelationship.generate_id(
                        stix_entity["id"],
                        country_location.id,
                        cl[ckey]["firstseen"],
                        cl[ckey]["lastseen"],
                    ),
                    where_sighted_refs=[country_location.id],
                    count=cl[ckey]["count"],
                    first_seen=cl[ckey]["firstseen"],
                    last_seen=cl[ckey]["lastseen"],
                    # As SDO are not supported in official STIX, we use a fake ID in ref
                    # Worker will use custom_properties instead
                    sighting_of_ref="indicator--c1034564-a9fb-429b-a1c1-c80116cc8e1e",  # Fake
                    custom_properties={"x_opencti_sighting_of_ref": stix_entity["id"]},
                )
                add_object(sighting)

        # Geolocation of the IP itself, whatever the branch above
        ip_country_code = data.get("countryCode")
        if ip_country_code:
            country_location = locations.get(ip_country_code)
            if country_location is None:
                country_location = self._build_country(ip_country_code)
                locations[ip_country_code] = country_location
                add_object(country_location)
            located_at = stix2.Relationship(
                id=StixCoreRelationship.generate_id(
                    "located-at", stix_entity["id"], country_location.id
                ),
                relationship_type="located-at",
                source_ref=stix_entity["id"],
                target_ref=country_location.id,
                created_by_ref=self.author.id,
            )
            add_object(self.author)
            add_object(located_at)

    # Start the main loop
    def run(self):
        self.helper.listen(message_callback=self._process_message)
