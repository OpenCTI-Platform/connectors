# coding: utf-8

import time
from typing import TYPE_CHECKING, Dict

from intezer_api import IntezerApi
from pycti import OpenCTIConnectorHelper

if TYPE_CHECKING:
    from internal_enrichment_connector.settings import ConnectorSettings


class IntezerSandboxConnector:
    def __init__(self, config: "ConnectorSettings", helper: OpenCTIConnectorHelper):
        self.config = config
        self.helper = helper

        self.identity = self.helper.api.identity.create(
            type="Organization",
            name="Intezer Sandbox",
            description="Intezer Sandbox",
        )["standard_id"]

        self.octi_api_url = str(self.config.opencti.url).rstrip("/")

        # Get api key from config, use to instantiate the client
        self.intezer_client = IntezerApi(
            api_key=self.config.intezer_sandbox.api_key.get_secret_value()
        )

        # Other config settings
        self.family_color = self.config.intezer_sandbox.family_color
        self.malicious_color = self.config.intezer_sandbox.malicious_color
        self.trusted_color = self.config.intezer_sandbox.trusted_color
        self.unknown_color = self.config.intezer_sandbox.unknown_color
        self.suspicious_color = self.config.intezer_sandbox.suspicious_color
        self.max_tlp = f"TLP:{self.config.connector.max_tlp.upper()}"

    def _process_report(self, observable, report):
        self.helper.log_info(report)

        # Create external reference
        analysis_url = report["result"]["analysis_url"]
        external_reference = self.helper.api.external_reference.create(
            source_name="Intezer Sandbox Results",
            url=analysis_url,
            description="Intezer Sandbox Results",
        )
        self.helper.api.stix_cyber_observable.add_external_reference(
            id=observable["id"],
            external_reference_id=external_reference["id"],
        )

        # Attach family name as label if present
        if "family_name" in report["result"] and report["result"]["family_name"]:
            family_label = self.helper.api.label.create(
                value=report["result"]["family_name"], color=self.family_color
            )
            self.helper.api.stix_cyber_observable.add_label(
                id=observable["id"], label_id=family_label["id"]
            )

        # Attach verdict as label with color
        color = self.malicious_color
        verdict = report["result"]["verdict"]
        if verdict == "suspicious":
            color = self.suspicious_color
        elif verdict == "unknown":
            color = self.unknown_color
        elif verdict == "trusted":
            color = self.trusted_color

        verdict_label = self.helper.api.label.create(value=verdict, color=color)
        self.helper.api.stix_cyber_observable.add_label(
            id=observable["id"], label_id=verdict_label["id"]
        )

        return "Nothing to attach"

    def _process_file(self, observable):
        if not observable["importFiles"]:
            raise ValueError(f"No files found for {observable['observable_value']}")

        # Build the URI to download the file
        file_name = observable["importFiles"][0]["name"]
        file_id = observable["importFiles"][0]["id"]
        file_uri = f"{self.octi_api_url}/storage/get/{file_id}"
        file_contents = self.helper.api.fetch_opencti_file(file_uri, True)

        # Submit sample for analysis
        result_url = self.intezer_client.upload_file(
            file_name=file_name, file_contents=file_contents
        )

        # Wait for the analysis to finish
        status = None
        report = None
        while True:
            report = self.intezer_client.get_analysis_report(result_url)
            status = report["status"]

            if status == "succeeded":
                break
            elif status == "error" or status == "failed" or status == "expired":
                raise ValueError(
                    f"Intezer Sandbox failed to analyze {file_name}, status: {status}."
                )

            self.helper.log_info(f"Analysis for {file_name} has status {status}...")
            time.sleep(20)

        self.helper.log_info("Analysis succeeded, processing results...")

        return self._process_report(observable, report)

    def _process_observable(self, observable):
        self.helper.log_info(
            "Processing the observable " + observable["observable_value"]
        )

        # If File, Artifact
        if observable["entity_type"] == "Artifact":
            return self._process_file(observable)
        else:
            raise ValueError(
                f"Failed to process observable, {observable['entity_type']} is not a supported entity type."
            )

    def _process_message(self, data: Dict):
        observable = data["enrichment_entity"]

        # Extract TLP
        tlp = "TLP:CLEAR"
        for marking_definition in observable["objectMarking"]:
            if marking_definition["definition_type"] == "TLP":
                tlp = marking_definition["definition"]
        if not OpenCTIConnectorHelper.check_max_tlp(tlp, self.max_tlp):
            raise ValueError(
                "Do not send any data, TLP of the observable is greater than MAX TLP"
            )
        return self._process_observable(observable)

    # Start the main loop
    def start(self):
        self.helper.listen(message_callback=self._process_message)
