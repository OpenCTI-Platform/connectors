import base64
import sys
import traceback
from typing import Dict

import requests
from connector import ConnectorSettings
from connectors_sdk import InternalEnrichmentConnector
from connectors_sdk.settings.exceptions import ConfigValidationError
from intelix import intelixlookup
from pycti import OpenCTIConnectorHelper
from pydantic import ValidationError


class ConnectorStart:
    def __init__(self, settings: ConnectorSettings, helper: OpenCTIConnectorHelper):
        self.settings = settings
        self.helper = helper
        self.client_id = settings.intelix.client_id
        self.client_secret = settings.intelix.client_secret.get_secret_value()
        self.intelix_region_uri = str(settings.intelix.region_uri).rstrip("/")
        self.token = self._get_token()

    def _get_token(self):
        creds = f"{self.client_id}:{self.client_secret}"
        t = base64.b64encode(creds.encode("UTF-8")).decode("ascii")
        d = {"grant_type": "client_credentials"}
        h = {
            "Authorization": f"Basic {t}",
            "Content-Type": "application/x-www-form-urlencoded",
        }
        r = requests.post("https://api.labs.sophos.com/oauth2/token", headers=h, data=d)
        if r.ok:
            r = r.json()
            return r["access_token"]
        else:
            raise ValueError("Unable to authenticate with Intelix")

    def _process_message(self, data: Dict) -> str:
        observable = data["enrichment_entity"]
        observable_id = observable["standard_id"]
        observable_value = observable["observable_value"]
        observable_type = observable["entity_type"]
        if not InternalEnrichmentConnector.is_entity_tlp_allowed(
            [
                marking["definition"]
                for marking in observable.get("objectMarking") or []
                if marking.get("definition_type") == "TLP"
            ],
            self.settings.connector.max_tlp,
        ):
            raise ValueError(
                "Do not send any data, TLP of the observable is greater than MAX TLP"
            )
        self.helper.log_info(observable)
        analysis = intelixlookup(
            self.token, observable_value, self.intelix_region_uri, observable_type
        )
        self.helper.log_info(analysis)
        return self._send_knowledge(observable_id, analysis, observable_value)

    def _send_knowledge(self, observable_id, analysis, observable_value):
        # Create external reference
        external_reference = self.helper.api.external_reference.create(
            source_name=f"SophosLabs Intelix {observable_value}",
            url=analysis["url"],
            description=f"SophosLabs Intelix Results: \
                        \nDescription:  {analysis['description']} \
                        \nCategory:     {analysis['category'].title()}",
        )

        self.helper.api.stix_cyber_observable.add_external_reference(
            id=observable_id,
            external_reference_id=external_reference["id"],
        )

        label = self.helper.api.label.create(
            value=analysis["category"], color=analysis["labelcolor"]
        )

        self.helper.api.stix_cyber_observable.add_label(
            id=observable_id, label_id=label["id"]
        )

        return f"Processing {observable_value} with SophosLabs Intelix"

    # Start the main loop
    def start(self) -> None:
        self.helper.listen(message_callback=self._process_message)


def main() -> None:
    try:
        settings = ConnectorSettings()
        helper = OpenCTIConnectorHelper(config=settings.to_helper_config())
        connector = ConnectorStart(settings=settings, helper=helper)
        connector.start()
    except ConfigValidationError as e:
        # The chained pydantic error embeds the raw input (client secret, token):
        # print only the field locations and messages.
        print(f"{e}", file=sys.stderr)
        if isinstance(e.__cause__, ValidationError):
            for error in e.__cause__.errors(include_input=False, include_url=False):
                location = ".".join(str(part) for part in error["loc"])
                print(f"  {location}: {error['msg']}", file=sys.stderr)
        sys.exit(1)
    except Exception:
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
