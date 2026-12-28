# -*- coding: utf-8 -*-
"""CrowdSec internal enrichment module."""

import time
from typing import Any, Dict
from urllib.parse import urljoin

from connectors_sdk import InternalEnrichmentConnector
from pycti import OpenCTIConnectorHelper

from .builder import CrowdSecBuilder
from .client import CrowdSecClient, QuotaExceedException
from .constants import CTI_API_URL, CTI_URL
from .helper import (
    get_ip_version,
    handle_none_cti_value,
    handle_observable_description,
)
from .settings import ConnectorSettings


class CrowdSecEnrichment:
    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        self.crowdsec_ent = None
        self.config = config
        self.helper = helper
        crowdsec_config = self.config.crowdsec
        self.crowdsec_cti_key = crowdsec_config.key.get_secret_value()
        self.crowdsec_api_version = crowdsec_config.api_version
        self.max_tlp = self.config.connector.max_tlp
        self.min_delay_between_enrichments = (
            crowdsec_config.min_delay_between_enrichments
        )
        self.last_enrichment_date_in_description = (
            crowdsec_config.last_enrichment_date_in_description
        )
        self.create_targeted_countries_sightings = (
            crowdsec_config.create_targeted_countries_sightings
        )
        self.indicator_create_from = crowdsec_config.indicator_create_from
        self.attack_pattern_create_from_mitre = (
            crowdsec_config.attack_pattern_create_from_mitre
        )
        self.vulnerability_create_from_cve = (
            crowdsec_config.vulnerability_create_from_cve
        )
        self.create_note = crowdsec_config.create_note
        self.create_sighting = crowdsec_config.create_sighting
        self.api_base_url = f"{CTI_API_URL}{self.crowdsec_api_version}/"
        self.client = CrowdSecClient(
            helper=self.helper,
            url=self.api_base_url,
            api_key=self.crowdsec_cti_key,
        )
        self.builder = None

    def enrich_observable(self, observable: Dict, stix_observable: Dict):
        self.helper.metric.inc("run_count")
        self.helper.metric.state("running")
        observable_id = observable["standard_id"]
        ip = observable["value"]
        ip_version = get_ip_version(ip)
        if not ip_version:
            return f"Invalid IP address: {ip}"
        observable_markings = [
            objectMarking["standard_id"]
            for objectMarking in observable["objectMarking"]
        ]
        indicator = None
        # Retrieve CrowdSec CTI data for IP
        try:
            cti_data: Dict[str, Any] = self.client.get_crowdsec_cti_for_ip(ip)
        except QuotaExceedException as ex:
            raise ex

        if not cti_data:
            return f"No return data from CrowdSec CTI for IP: {ip}"

        # Retrieve specific data from CTI
        self.helper.log_debug(f"CTI data for {ip}: {cti_data}")
        reputation = cti_data.get("reputation", "")
        mitre_techniques = handle_none_cti_value(cti_data.get("mitre_techniques", []))
        cves = handle_none_cti_value(cti_data.get("cves", []))

        # Initialize builder
        self.builder = CrowdSecBuilder(self.helper, self.config, cti_data)
        # Add CTI url as external reference to observable
        cti_external_reference = self.builder.add_external_reference_to_observable(
            stix_observable=stix_observable,
            source_name="CrowdSec CTI",
            url=urljoin(CTI_URL, ip),
            description="CrowdSec CTI url for this IP",
        )
        # Initialize external reference for sightings
        sighting_ext_refs = [cti_external_reference]
        # Handle labels
        self.builder.handle_labels(observable_id=observable_id)
        # Start Bundle creation
        # Initialize bundle with observable
        self.builder.add_to_bundle([stix_observable])
        # Handle reputation
        if reputation in self.indicator_create_from:

            pattern = (
                f"[ipv4-addr:value = '{ip}']"
                if ip_version == 4
                else f"[ipv6-addr:value = '{ip}']"
            )
            indicator = self.builder.add_indicator_based_on(
                observable_id,
                stix_observable,
                pattern,
                observable_markings,
            )
        # Handle mitre_techniques
        attack_patterns = []
        for mitre_technique in mitre_techniques:
            mitre_external_reference = self.builder.create_external_ref_for_mitre(
                mitre_technique
            )
            sighting_ext_refs.append(mitre_external_reference)
            # Create attack pattern
            if self.attack_pattern_create_from_mitre:
                ext_ref = [mitre_external_reference]
                attack_pattern = self.builder.add_attack_pattern_for_mitre(
                    mitre_technique=mitre_technique,
                    markings=observable_markings,
                    indicator_id=(indicator.id if indicator else None),
                    observable_id=observable_id,
                    external_references=ext_ref,
                )
                attack_patterns.append(attack_pattern.id)
        # Handle CVEs
        if self.vulnerability_create_from_cve:
            for cve in cves:
                # Create vulnerability
                self.builder.add_vulnerability_from_cve(
                    cve, observable_markings, observable_id
                )
        # Handle target countries
        self.builder.handle_target_countries(
            attack_patterns=attack_patterns,
            markings=observable_markings,
            observable_id=(
                observable_id if self.create_targeted_countries_sightings else None
            ),
            indicator_id=(indicator.id if indicator else None),
        )
        # Add note
        if self.create_note:
            self.builder.add_note(
                observable_id=observable_id,
                markings=observable_markings,
            )
        # Create sightings relationship between CrowdSec organisation and observable
        if self.create_sighting:
            self.builder.add_sighting(
                observable_id=observable_id,
                markings=observable_markings,
                sighting_ext_refs=sighting_ext_refs,
                indicator=indicator if indicator else None,
            )
        # End of Bundle creation
        # Send Bundle to OpenCTI workers
        self.builder.send_bundle()

        self.helper.metric.state("idle")
        return f"CrowdSec enrichment completed for IP: {ip}"

    def _process_message(self, data: Dict):
        observable = data["enrichment_entity"]
        stix_observable = data["stix_entity"]
        tlp_levels = [
            marking_definition["definition"]
            for marking_definition in observable["objectMarking"]
            if marking_definition["definition_type"] == "TLP"
        ]

        if not InternalEnrichmentConnector.is_entity_tlp_allowed(
            tlp_levels, self.max_tlp
        ):
            raise ValueError(
                "Do not send any data, TLP of the observable is greater than MAX TLP"
            )

        # Early return if last enrichment was less than some configured time
        timestamp = int(time.time())
        database_observable = self.helper.api.stix_cyber_observable.read(
            id=observable["standard_id"]
        )
        handle_description = handle_observable_description(
            timestamp, database_observable
        )
        time_since_last_enrichment = handle_description["time_since_last_enrichment"]
        min_delay = self.min_delay_between_enrichments
        if time_since_last_enrichment != -1 and time_since_last_enrichment < min_delay:
            message = f"Last enrichment was less than {min_delay} seconds ago, skipping enrichment"
            self.helper.log_debug(message)
            return message

        if self.last_enrichment_date_in_description:
            description = handle_description["description"]
            self.helper.log_debug(f"Updating observable description: {description}")
            stix_observable["x_opencti_description"] = description

        return self.enrich_observable(observable, stix_observable)

    def start(self) -> None:
        self.helper.log_info("CrowdSec enrichment connector started")
        self.helper.listen(message_callback=self._process_message)
