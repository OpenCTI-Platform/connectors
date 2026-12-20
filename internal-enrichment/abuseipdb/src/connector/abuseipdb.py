from collections import defaultdict
from copy import deepcopy
from typing import Dict

import requests
import stix2
from connectors_sdk import InternalEnrichmentConnector
from dateutil.parser import parse
from pycti import (
    STIX_EXT_OCTI_SCO,
    Location,
    OpenCTIConnectorHelper,
    OpenCTIStix2,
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
            cl = defaultdict(dict)
            for report in data["reports"]:
                countryN = report.get("reporterCountryCode")
                if countryN in cl:
                    cl[countryN]["count"] += 1
                    cl[countryN]["firstseen"] = report["reportedAt"]
                else:
                    cl[countryN]["count"] = 1
                    cl[countryN]["firstseen"] = report["reportedAt"]
                    cl[countryN]["lastseen"] = report["reportedAt"]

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

            for ckey in list(cl.keys()):
                if ckey is None:
                    continue
                country_location = stix2.Location(
                    id=Location.generate_id(ckey, "Country"),
                    name=ckey,
                    country=ckey,
                    custom_properties={
                        "x_opencti_location_type": "Country",
                        "x_opencti_aliases": [ckey],
                    },
                )
                stix_objects.append(country_location)
                sighting = stix2.Sighting(
                    id=StixSightingRelationship.generate_id(
                        stix_entity["id"],
                        country_location.id,
                        parse(cl[ckey]["firstseen"]),
                        parse(cl[ckey]["lastseen"]),
                    ),
                    where_sighted_refs=[country_location.id],
                    count=cl[ckey]["count"],
                    first_seen=parse(cl[ckey]["firstseen"]),
                    last_seen=parse(cl[ckey]["lastseen"]),
                    # As SDO are not supported in official STIX, we use a fake ID in ref
                    # Worker will use custom_properties instead
                    sighting_of_ref="indicator--c1034564-a9fb-429b-a1c1-c80116cc8e1e",  # Fake
                    custom_properties={"x_opencti_sighting_of_ref": stix_entity["id"]},
                )
                stix_objects.append(sighting)

    # Start the main loop
    def run(self):
        self.helper.listen(message_callback=self._process_message)
