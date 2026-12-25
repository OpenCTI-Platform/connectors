from typing import Dict

from pycti import CustomObservableText, OpenCTIConnectorHelper, StixCoreRelationship
from src.google_client.client import GoogleDNSClient
from src.models.configs.config_loader import ConfigLoader
from stix2 import TLP_WHITE, Bundle, DomainName, IPv4Address, Relationship


class GoogleDNSConnector:
    def __init__(self, config: ConfigLoader, helper: OpenCTIConnectorHelper):
        self.config = config
        self.helper = helper

        self.dns_client = GoogleDNSClient()

    def _build_ip_addrs(self, domain, a_records) -> list:
        self.helper.log_debug("Creating and sending STIX bundle")

        objects = []
        for record in a_records:
            # Create IPv4 Addr
            ipv4 = IPv4Address(
                value=record,
                object_marking_refs=TLP_WHITE,
            )
            objects.append(ipv4)
            self.helper.log_debug("Created IPv4 Addr")

            # Create resolves-to Relationship from Domain Name to IPv4 Addr
            relationship = Relationship(
                id=StixCoreRelationship.generate_id(
                    "resolves-to", domain["standard_id"], ipv4.id
                ),
                relationship_type="resolves-to",
                source_ref=domain["standard_id"],
                target_ref=ipv4.id,
                object_marking_refs=TLP_WHITE,
                confidence=100,
            )
            objects.append(relationship)
            self.helper.log_debug("Created Relationship from Domain Name to IPv4 Addr")

        return objects

    def _build_nameservers(self, domain, ns_records) -> list:
        self.helper.log_debug("Creating and sending STIX bundle")

        objects = []
        for record in ns_records:
            # Create Domain Name
            ns_domain = DomainName(
                value=record,
                object_marking_refs=TLP_WHITE,
            )
            objects.append(ns_domain)
            self.helper.log_debug("Created Domain Name")

            # Create resolves-to Relationship from Domain Name to Domain Name
            if domain["standard_id"] != ns_domain.id:
                relationship = Relationship(
                    id=StixCoreRelationship.generate_id(
                        "resolves-to", domain["standard_id"], ns_domain.id
                    ),
                    relationship_type="resolves-to",
                    source_ref=domain["standard_id"],
                    target_ref=ns_domain.id,
                    description="name-server",
                    object_marking_refs=TLP_WHITE,
                    confidence=100,
                )
                objects.append(relationship)
                self.helper.log_debug(
                    "Created Relationship from Domain Name to Domain Name"
                )

        return objects

    def _build_cname_domains(self, domain, cname_records) -> list:
        self.helper.log_debug("Creating and sending STIX bundle")

        objects = []
        for record in cname_records:
            # Create Domain Name Addr
            cname_domain = DomainName(
                value=record,
                object_marking_refs=TLP_WHITE,
            )
            objects.append(cname_domain)
            self.helper.log_debug("Created Domain Name")

            # Create resolves-to Relationship from Domain Name to Domain Name
            if domain["standard_id"] != cname_domain.id:
                relationship = Relationship(
                    id=StixCoreRelationship.generate_id(
                        "resolves-to", domain["standard_id"], cname_domain.id
                    ),
                    relationship_type="resolves-to",
                    source_ref=domain["standard_id"],
                    target_ref=cname_domain.id,
                    description="cname",
                    object_marking_refs=TLP_WHITE,
                    confidence=100,
                )
                objects.append(relationship)
                self.helper.log_debug(
                    "Created Relationship from Domain Name to Domain Name"
                )

        return objects

    def _build_mx_domains(self, domain, mx_records) -> list:
        self.helper.log_debug("Creating and sending STIX bundle")

        objects = []
        for record in mx_records:
            # Create Domain Name Addr
            mx_domain = DomainName(
                value=record,
                object_marking_refs=TLP_WHITE,
            )
            objects.append(mx_domain)
            self.helper.log_debug("Created Domain Name")

            # Create resolves-to Relationship from Domain Name to Domain Name
            if domain["standard_id"] != mx_domain.id:
                relationship = Relationship(
                    id=StixCoreRelationship.generate_id(
                        "resolves-to", domain["standard_id"], mx_domain.id
                    ),
                    relationship_type="resolves-to",
                    source_ref=domain["standard_id"],
                    target_ref=mx_domain.id,
                    description="mx",
                    object_marking_refs=TLP_WHITE,
                    confidence=100,
                )
                objects.append(relationship)
                self.helper.log_debug(
                    "Created Relationship from Domain Name to Domain Name"
                )

        return objects

    def _build_txt_objects(self, domain, txt_records) -> list:
        self.helper.log_debug("Creating and sending STIX bundle")

        objects = []
        for record in txt_records:
            # Create a Text Observable
            txt_object = CustomObservableText(
                value=record,
                object_marking_refs=TLP_WHITE,
            )
            objects.append(txt_object)
            self.helper.log_debug("Created Text Observable")

            # Create related-to Relationship from Domain Name to Text
            relationship = Relationship(
                id=StixCoreRelationship.generate_id(
                    "related-to", domain["standard_id"], txt_object.id
                ),
                relationship_type="related-to",
                source_ref=domain["standard_id"],
                target_ref=txt_object.id,
                description="TXT",
                object_marking_refs=TLP_WHITE,
                confidence=100,
            )
            objects.append(relationship)
            self.helper.log_debug("Created Relationship from Domain Name to Text")

        return objects

    def _process_message(self, data: Dict) -> str:
        is_playbook = self.helper.playbook is not None
        sent_bundle = False
        try:
            domain = data["enrichment_entity"]
            errors = []
            playbook_objects = []

            for record_type, get_records, build_objects in (
                ("NS", self.dns_client.ns, self._build_nameservers),
                ("A", self.dns_client.a, self._build_ip_addrs),
                ("CNAME", self.dns_client.cname, self._build_cname_domains),
                ("MX", self.dns_client.mx, self._build_mx_domains),
                ("TXT", self.dns_client.txt, self._build_txt_objects),
            ):
                self.helper.log_debug(
                    f"Getting '{record_type}' records via Google Public DNS"
                )
                try:
                    records = get_records(domain["observable_value"])
                except Exception as err:
                    # Keep going with the other record types, the error is raised
                    # at the end of the run
                    self.helper.connector_logger.warning(
                        "Google Public DNS query failed, trying the next record type",
                        meta={"record_type": record_type, "error": str(err)},
                    )
                    errors.append(err)
                    continue
                if any(records):
                    objects = build_objects(domain, records)
                    if is_playbook:
                        playbook_objects.extend(objects)
                        continue
                    bundle = Bundle(objects=objects).serialize()
                    sent_bundle = True
                    self.helper.send_stix2_bundle(bundle)

            if is_playbook:
                # Each bundle runs the next playbook step: send only one, also
                # without results. The first object of an ID is kept, so a record
                # that points to the domain does not replace the original object.
                bundle = self.helper.stix2_create_bundle(
                    self.helper.stix2_deduplicate_objects(
                        data["stix_objects"] + playbook_objects
                    )
                )
                sent_bundle = True
                self.helper.send_stix2_bundle(bundle)

            if errors:
                raise errors[0]

            return "Done"
        except Exception:
            # A playbook waits for a bundle: send the original objects back
            if not sent_bundle and is_playbook:
                bundle = self.helper.stix2_create_bundle(data["stix_objects"])
                self.helper.send_stix2_bundle(bundle)
            # pycti catches the error and reports it to OpenCTI
            raise

    def start(self) -> None:
        self.helper.log_info("Google DNS connector started")
        self.helper.listen(message_callback=self._process_message)
