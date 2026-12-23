import datetime
import json
import sys
import time
from datetime import date, timedelta

import requests
import stix2
from pycti import (
    Indicator,
    MarkingDefinition,
    OpenCTIConnectorHelper,
    StixCoreRelationship,
)
from settings import ConnectorSettings


class Cisco_SMA:
    """Cisco_SMA connector"""

    def __init__(self):
        """Initializer"""

        # Instantiate the connector helper from config
        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())
        self.stix_domain = []

        # Extra config
        self.ioc_score = self.config.cisco_sma.ioc_score
        self.cisco_sma_api_key = self.config.cisco_sma.api_key.get_secret_value()
        self.cisco_sma_url = self.config.cisco_sma.url
        self.cisco_sma_autorun_registry = self.config.cisco_sma.autorun_registry
        self.cisco_sma_banking_dns = self.config.cisco_sma.banking_dns
        self.cisco_sma_dga_dns = self.config.cisco_sma.dga_dns
        self.cisco_sma_dll_hijacking_dns = self.config.cisco_sma.dll_hijacking_dns
        self.cisco_sma_doc_net_com_dns = self.config.cisco_sma.doc_net_com_dns
        self.cisco_sma_downloaded_pe_dns = self.config.cisco_sma.downloaded_pe_dns
        self.cisco_sma_dynamic_dns = self.config.cisco_sma.dynamic_dns
        self.cisco_sma_irc_dns = self.config.cisco_sma.irc_dns
        self.cisco_sma_modified_hosts_dns = self.config.cisco_sma.modified_hosts_dns
        self.cisco_sma_parked_dns = self.config.cisco_sma.parked_dns
        self.cisco_sma_public_ip_check_dns = self.config.cisco_sma.public_ip_check_dns
        self.cisco_sma_ransomware_dns = self.config.cisco_sma.ransomware_dns
        self.cisco_sma_rat_dns = self.config.cisco_sma.rat_dns
        self.cisco_sma_scheduled_tasks = self.config.cisco_sma.scheduled_tasks
        self.cisco_sma_sinkholed_ip_dns = self.config.cisco_sma.sinkholed_ip_dns
        self.cisco_sma_stolen_cert_dns = self.config.cisco_sma.stolen_cert_dns
        self.cisco_sma_marking = self.config.cisco_sma.marking

    def set_marking(self):
        if (
            self.cisco_sma_marking == "TLP:WHITE"
            or self.cisco_sma_marking == "TLP:CLEAR"
        ):
            marking = stix2.TLP_WHITE
        elif self.cisco_sma_marking == "TLP:GREEN":
            marking = stix2.TLP_GREEN
        elif self.cisco_sma_marking == "TLP:AMBER":
            marking = stix2.TLP_AMBER
        elif self.cisco_sma_marking == "TLP:AMBER+STRICT":
            marking = stix2.MarkingDefinition(
                id=MarkingDefinition.generate_id("TLP", "TLP:AMBER+STRICT"),
                definition_type="statement",
                definition={"statement": "custom"},
                allow_custom=True,
                x_opencti_definition_type="TLP",
                x_opencti_definition="TLP:AMBER+STRICT",
            )
        elif self.cisco_sma_marking == "TLP:RED":
            marking = stix2.TLP_RED
        else:
            marking = stix2.MarkingDefinition(
                id=MarkingDefinition.generate_id("TLP", "TLP:AMBER+STRICT"),
                definition_type="TLP",
                definition={"TLP": "AMBER+STRICT"},
                allow_custom=True,
                x_opencti_definition_type="TLP",
                x_opencti_definition="TLP:AMBER+STRICT",
            )

        self.cisco_sma_marking = marking

    def cisco_sma_api_get(self):
        try:
            today_date = date.today()
            current_date = (today_date - timedelta(days=1)).strftime("%Y-%m-%d")
            cisco_sma_result = []
            true_attributes = [
                attr[1]
                for attr, value in [
                    (
                        ["cisco_sma", "autorun-registry"],
                        self.cisco_sma_autorun_registry,
                    ),
                    (["cisco_sma", "banking-dns"], self.cisco_sma_banking_dns),
                    (["cisco_sma", "dga-dns"], self.cisco_sma_dga_dns),
                    (
                        ["cisco_sma", "dll-hijacking-dns"],
                        self.cisco_sma_dll_hijacking_dns,
                    ),
                    (["cisco_sma", "doc-net-com-dns"], self.cisco_sma_doc_net_com_dns),
                    (
                        ["cisco_sma", "downloaded-pe-dns"],
                        self.cisco_sma_downloaded_pe_dns,
                    ),
                    (["cisco_sma", "dynamic-dns"], self.cisco_sma_dynamic_dns),
                    (["cisco_sma", "irc-dns"], self.cisco_sma_irc_dns),
                    (
                        ["cisco_sma", "modified-hosts-dns"],
                        self.cisco_sma_modified_hosts_dns,
                    ),
                    (["cisco_sma", "parked-dns"], self.cisco_sma_parked_dns),
                    (
                        ["cisco_sma", "public-ip-check-dns"],
                        self.cisco_sma_public_ip_check_dns,
                    ),
                    (["cisco_sma", "ransomware-dns"], self.cisco_sma_ransomware_dns),
                    (["cisco_sma", "rat-dns"], self.cisco_sma_rat_dns),
                    (["cisco_sma", "scheduled-tasks"], self.cisco_sma_scheduled_tasks),
                    (
                        ["cisco_sma", "sinkholed-ip-dns"],
                        self.cisco_sma_sinkholed_ip_dns,
                    ),
                    (["cisco_sma", "stolen-cert-dns"], self.cisco_sma_stolen_cert_dns),
                ]
                if value
            ]
            for category in true_attributes:
                url = f"{self.cisco_sma_url}{category}_{current_date}.json?api_key={self.cisco_sma_api_key}"
                response = requests.get(url, verify=False, timeout=(20000, 20000))
                r_json_raw = response.json()
                r_json = json.dumps(r_json_raw, indent=4)
                cisco_sma_result.append(r_json)
            return cisco_sma_result, true_attributes
        except Exception as e:
            self.helper.log_error(
                f"Error while getting intelligence from Cisco_SMA: {e}"
            )

    def create_stix_object(self, domain, description, label, identity_id):
        pattern = f"[domain-name:value = '{domain}']"
        observable_type = "Domain-Name"
        name = domain
        observable = stix2.DomainName(
            value=name,
            object_marking_refs=[self.cisco_sma_marking],
            custom_properties={
                "x_opencti_score": self.ioc_score,
                "x_opencti_description": description,
                "created_by_ref": identity_id,
            },
        )
        self.stix_domain.append(observable)

        if pattern:
            indicator = stix2.Indicator(
                id=Indicator.generate_id(pattern),
                name=name,
                pattern=pattern,
                pattern_type="stix",
                description=description,
                created_by_ref=identity_id,
                labels=label,
                object_marking_refs=[self.cisco_sma_marking],
                custom_properties={
                    "x_opencti_score": self.ioc_score,
                    "x_opencti_main_observable_type": observable_type,
                },
            )

            self.stix_domain.append(indicator)

            relationship = stix2.Relationship(
                id=StixCoreRelationship.generate_id(
                    "based-on", indicator["id"], observable["id"]
                ),
                relationship_type="based-on",
                source_ref=indicator["id"],
                target_ref=observable["id"],
                created_by_ref=identity_id,
                object_marking_refs=[self.cisco_sma_marking],
            )
            self.stix_domain.append(relationship)

    def create_stix_bundle(self, data, true_attributes):
        from pycti import Identity as pyctiIdentity

        identity_id = pyctiIdentity.generate_id("Cisco SMA", "organization")
        identity = stix2.Identity(
            id=identity_id,
            spec_version="2.1",
            name="Cisco SMA",
            identity_class="organization",
            type="identity",
            object_marking_refs=[stix2.TLP_WHITE["id"]],
        )

        k = 0
        self.stix_domain.append(identity)
        self.stix_domain.append(self.cisco_sma_marking)
        for i in data:
            if len(i) > 2:
                json_data = json.loads(i)
                domain_list = [item["domain"] for item in json_data]
                description = [item["description"] for item in json_data][0]
                label = true_attributes[k]
                for domain in domain_list:
                    self.create_stix_object(domain, description, label, identity_id)
                k = k + 1
            else:
                k = k + 1

        bundle = stix2.Bundle(
            objects=self.stix_domain,
            allow_custom=True,
        )
        return bundle

    def opencti_bundle(self, work_id):
        data, true_attributes = self.cisco_sma_api_get()
        stix_bundle = self.create_stix_bundle(data, true_attributes)
        bundle_dict = json.loads(str(stix_bundle))
        bundle_dict = json.dumps(bundle_dict, indent=4)
        self.helper.send_stix2_bundle(bundle_dict, work_id=work_id)

    def send_bundle(self, work_id, serialized_bundle: str):
        try:
            self.helper.send_stix2_bundle(
                serialized_bundle,
                entities_types=self.helper.connect_scope,
                work_id=work_id,
            )
        except Exception as e:
            self.helper.connector_logger.error(f"Error while sending bundle: {e}")

    def process_data(self):
        try:
            self.helper.connector_logger.info("Synchronizing with Cisco_SMA APIs...")
            timestamp = int(time.time())
            now = datetime.datetime.fromtimestamp(timestamp, datetime.timezone.utc)
            friendly_name = "Cisco_SMA run @ " + now.strftime("%Y-%m-%d %H:%M:%S")
            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id, friendly_name
            )
            current_state = self.helper.get_state()
            if current_state is None:
                self.helper.set_state(
                    {"last_run": str(now.strftime("%Y-%m-%d %H:%M:%S"))}
                )
            current_state = self.helper.get_state()
            self.helper.connector_logger.info(
                "Get IOC since " + current_state["last_run"]
            )
            self.opencti_bundle(work_id)
            self.helper.set_state({"last_run": now.astimezone().isoformat()})
            message = "End of synchronization"
            self.helper.api.work.to_processed(work_id, message)
            self.helper.connector_logger.info(message)
        except (KeyboardInterrupt, SystemExit):
            self.helper.connector_logger.info("Connector stop")
            sys.exit(0)
        except Exception as e:
            self.helper.connector_logger.error(str(e))

    def run(self):
        self.helper.connector_logger.info("Fetching Cisco_SMA datasets...")
        self.set_marking()
        get_run_and_terminate = getattr(self.helper, "get_run_and_terminate", None)
        if callable(get_run_and_terminate) and self.helper.get_run_and_terminate():
            self.process_data()
            self.helper.force_ping()
        else:
            while True:
                self.process_data()
                time.sleep(int(self.config.connector.duration_period.total_seconds()))


if __name__ == "__main__":
    try:
        connector = Cisco_SMA()
        connector.run()
    except Exception:
        import traceback

        traceback.print_exc()
        time.sleep(10)
        sys.exit(1)
