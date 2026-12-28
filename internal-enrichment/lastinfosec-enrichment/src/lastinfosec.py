# coding: utf-8

import json
import sys
import time
from typing import Dict

import requests
from connectors_sdk import InternalEnrichmentConnector
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


class LastInfoSecEnrichment:
    def __init__(self):
        # Instantiate the connector helper from the connector settings
        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())
        self.api_url = "https://api.client.lastinfosec.com/v2"
        self.lastinfosec_apikey = self.config.lastinfosec.api_key_cti.get_secret_value()
        self.proxy_http = self.config.proxy.http
        self.proxy_https = self.config.proxy.https

    def _send_knowledge(self, observable, report, value):
        # Create external reference
        external_reference = self.helper.api.external_reference.create(
            source_name="Last Info Sec",
            url="{}/stix21/search/".format(self.api_url),
            description="LastInfoSec Threat Feed",
        )
        self.helper.api.stix_cyber_observable.add_external_reference(
            id=observable["id"],
            external_reference_id=external_reference["id"],
        )
        # Send bundle
        bundle = json.dumps(
            report
        )  # Python uses single quotes and STIX2.1 needs double quotes
        bundles_sent = self.helper.send_stix2_bundle(bundle)
        return "Sent " + str(len(bundles_sent)) + " stix bundle(s) for worker import"

    def _process_message(self, data: Dict):
        observable = data["enrichment_entity"]
        value = observable["observable_value"]

        # Skip the entities marked with a TLP higher than the allowed one
        tlps = [
            marking_definition["definition"]
            for marking_definition in observable.get("objectMarking", [])
            if marking_definition["definition_type"] == "TLP"
        ]
        if not InternalEnrichmentConnector.is_entity_tlp_allowed(
            tlps, self.config.connector.max_tlp
        ):
            return "Do not send any data, TLP of the observable is greater than MAX TLP"

        proxy_dic = {}
        if self.proxy_http is not None:
            proxy_dic["http"] = self.proxy_http
        if self.proxy_https is not None:
            proxy_dic["https"] = self.proxy_https

        body = {"value": value}
        url = "{}/stix21/search/?api_key={}&platform=opencti".format(
            self.api_url, self.lastinfosec_apikey
        )
        response = requests.post(url, json=body, proxies=proxy_dic)

        if response.status_code == 422:
            return "{} not found...".format(value)
        else:
            response.raise_for_status()

        json_resp = response.json()
        return self._send_knowledge(observable, json_resp["message"][0], value)

    # Start the main loop
    def start(self):
        self.helper.listen(message_callback=self._process_message)


if __name__ == "__main__":
    try:
        lis_enrichment = LastInfoSecEnrichment()
        lis_enrichment.start()
    except Exception as e:
        print(e)
        time.sleep(10)
        sys.exit(0)
