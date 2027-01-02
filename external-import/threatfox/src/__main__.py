"""ThreatFox connector"""

from __future__ import annotations

import csv
import http.client
import io
import os
import ssl
import sys
import time
import traceback
import urllib.error
import urllib.request
import zipfile
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Dict, Iterable, Iterator, List, Optional, Tuple, Union

import stix2
import validators
from connectors_sdk import ProviderApiError
from connectors_sdk.exceptions.error import DataRetrievalError
from connectors_sdk.shared.spamhaus import SpamhausClient
from pycti import (
    Indicator,
    Malware,
    OpenCTIConnectorHelper,
    StixCoreRelationship,
)
from pycti import __version__ as pycti_version
from src.models.configs.config_loader import ConfigLoader
from stix2.base import _Observable as Observable
from stix2.exceptions import InvalidValueError

ALL_TYPES = "all_types"
BASE_PATH = os.path.dirname(os.path.abspath(__file__))
RETRY_BASE_DELAY = 60  # seconds, first retry after a failed run
# Bounds 2**n for a long run of failures; the interval caps the delay long before.
MAX_BACKOFF_EXPONENT = 30
# Spamhaus commercial API (JWT): query endpoint and page size (the API maximum).
SPAMHAUS_IOCS_PATH = "/threatfox/v1/iocs"
SPAMHAUS_PAGE_SIZE = 100
# Without a checkpoint, ask for the same window as the community `recent.csv`.
SPAMHAUS_FIRST_RUN_WINDOW = timedelta(days=2)
RFC3339_UTC = "%Y-%m-%dT%H:%M:%SZ"


class ThreatFoxDownloadError(DataRetrievalError):
    """Download of the ThreatFox export failed; the message never holds the URL."""


def _value_pattern(object_path: str, value: str) -> str:
    """Build the STIX pattern that matches a value.

    stix2 escapes the value, backslashes first and single quotes second. A raw
    value placed between single quotes gives an invalid pattern, or a pattern
    that matches another value, when it holds one of them.
    """
    comparison = stix2.EqualityComparisonExpression(
        stix2.ObjectPath.make_object_path(object_path),
        stix2.StringConstant(value),
    )
    return f"[{comparison}]"


# pylint:disable=too-many-instance-attributes
class ThreatFox:
    """ThreatFox connector"""

    # Commercial mode only (set in `__init__`); None means community mode.
    spamhaus_client: Optional[SpamhausClient] = None
    # Whether a community Auth-Key can take over when the commercial mode fails.
    community_fallback: bool = True
    # Set by `fetch_rows` when the current run was served by the community export
    # after the commercial mode failed.
    csv_fallback_used: bool = False

    def __init__(self):
        """Initializer"""

        # Instantiate the connector helper from config
        self.config = ConfigLoader()
        self.helper = OpenCTIConnectorHelper(config=self.config.model_dump_pycti())

        # Extra config
        if self.config.threatfox.has_legacy_csv_url:
            self.helper.connector_logger.warning(
                "THREATFOX_CSV_URL points to the retired public export and is "
                "ignored: the export URL is built from THREATFOX_AUTH_KEY. "
                "Remove THREATFOX_CSV_URL from the configuration."
            )
        self.threatfox_csv_url = self.config.threatfox.export_url
        self.community_fallback = self.config.threatfox.community_configured
        if self.config.threatfox.use_commercial:
            self.spamhaus_client = SpamhausClient(
                username=self.config.threatfox.spamhaus_username,
                password=self.config.threatfox.spamhaus_password,
                connector_name="threatfox",
                connector_version=pycti_version,
            )
            self.helper.connector_logger.info(
                "Spamhaus commercial mode enabled",
                meta={"community_fallback": self.community_fallback},
            )
        self.threatfox_import_offline = self.config.threatfox.import_offline
        self.threatfox_interval = self.config.threatfox.interval
        self.create_indicators = self.config.threatfox.create_indicators
        self.default_x_opencti_score = self.config.threatfox.default_x_opencti_score
        self.x_opencti_score_ip = self.config.threatfox.x_opencti_score_ip
        self.x_opencti_score_domain = self.config.threatfox.x_opencti_score_domain
        self.x_opencti_score_url = self.config.threatfox.x_opencti_score_url
        self.x_opencti_score_hash = self.config.threatfox.x_opencti_score_hash

        self.ioc_to_import = self.config.threatfox.ioc_to_import.split(",")
        self.ioc_to_import = [ioc.strip() for ioc in self.ioc_to_import]
        if len(self.ioc_to_import) == 0:
            self.ioc_to_import = [ALL_TYPES]

        self.identity: str = self.helper.api.identity.create(
            type="Organization",
            name="Threat Fox | Abuse.ch",
            description="abuse.ch is operated by a random swiss guy fighting malware for "
            "non-profit, running a couple of projects helping internet service providers "
            "and network operators protecting their infrastructure from malware.",
        )

    def get_interval(self) -> float:
        """Convert the threatfox_interval from days to millis"""

        return float(self.threatfox_interval) * 60 * 60 * 24

    def get_retry_delay(self, failed_attempts: int) -> float:
        """Seconds to wait after `failed_attempts` consecutive failed runs:
        1, 2, 4... minutes, capped at the interval."""

        exponent = min(failed_attempts - 1, MAX_BACKOFF_EXPONENT)
        return min(RETRY_BASE_DELAY * 2**exponent, self.get_interval())

    def get_x_opencti_score(self, observable_type: str) -> int:
        """Get the x_opencti_score for the observable type"""

        if observable_type == "IPv4-Addr":
            return self.x_opencti_score_ip or self.default_x_opencti_score
        if observable_type == "Domain-Name":
            return self.x_opencti_score_domain or self.default_x_opencti_score
        if observable_type == "Url":
            return self.x_opencti_score_url or self.default_x_opencti_score
        if observable_type == "StixFile":
            return self.x_opencti_score_hash or self.default_x_opencti_score
        return self.default_x_opencti_score

    def run(self):
        """Run the connector"""

        while True:
            try:
                self.loop()
            except (KeyboardInterrupt, SystemExit):
                self.helper.log_info("Connector stop")
                sys.exit(0)
            except Exception:  # pylint:disable=broad-exception-caught
                self.helper.log_error(traceback.format_exc())

            if self.helper.connect_run_and_terminate:
                self.helper.log_info("Connector stop")
                self.helper.force_ping()
                sys.exit(0)

            time.sleep(60)

    def loop(self) -> None:
        """Main connector loop"""

        # Get the current timestamp and check
        now_dt = datetime.now(UTC)
        now_ts = now_dt.timestamp()
        state = self.helper.get_state()
        if state is None:
            state = {}

        last_run_ts = state.get("last_run")
        if last_run_ts is None:
            self.helper.log_info("Connector has never run")
            last_run_ts = 0
        else:
            last_run_dt = datetime.fromtimestamp(last_run_ts, UTC)
            self.helper.log_info(f"Connector last run: {last_run_dt}")

        # After failed runs, wait for the backoff delay instead of the interval,
        # so a permanent error (revoked key, ...) does not start a new work
        # every minute.
        failed_attempts = state.get("failed_attempts", 0)
        if failed_attempts:
            wait = self.get_retry_delay(failed_attempts)
            elapsed = now_ts - state.get("last_failure", 0)
        else:
            wait = self.get_interval()
            elapsed = now_ts - last_run_ts

        next_dt = datetime.fromtimestamp(now_ts + self.get_interval(), UTC)
        if elapsed >= wait:
            self.helper.log_info("Connector will run!")
            if self.import_data(state, now_dt, now_ts):
                self.helper.log_info(
                    f"Last_run stored, next run in: {next_dt - now_dt}"
                )
            else:
                failed_attempts += 1
                self.helper.set_state(
                    {
                        **state,
                        "failed_attempts": failed_attempts,
                        "last_failure": now_ts,
                    }
                )
                self.helper.connector_logger.info(
                    "Run failed, last_run not stored, retrying after a backoff",
                    meta={
                        "failed_attempts": failed_attempts,
                        "next_attempt_in": str(
                            timedelta(seconds=self.get_retry_delay(failed_attempts))
                        ),
                    },
                )
        else:
            self.helper.log_info(
                f"Connector will not run, next run in: {timedelta(seconds=wait - elapsed)}"
            )

    def import_data(self, state: Dict, now_dt: datetime, now_ts: int) -> bool:
        """Pull and import ThreatFox data. Return False when the run failed."""

        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id,
            "Threat Fox run @ " + now_dt.strftime("%Y-%m-%d %H:%M:%S"),
        )

        last_processed_entry_running_max = 0
        self.csv_fallback_used = False

        try:
            bundle_objects = []

            last_processed_entry = state.get("last_processed_entry")  # epoch
            if last_processed_entry is None:
                self.helper.log_info(
                    "'last_processed_entry' state not found, setting it to epoch start."
                )
                last_processed_entry = 0

            last_processed_entry_running_max = last_processed_entry

            for i, ioc in enumerate(self.fetch_rows(last_processed_entry, now_dt)):
                # skip unwanted IOC types
                if ALL_TYPES not in self.ioc_to_import:
                    if ioc.type not in self.ioc_to_import:
                        self.helper.log_info(f"Unwanted ioc_type skipped: {ioc.type}")
                        continue

                # occasional logging
                if i % 5000 == 0:
                    self.helper.log_info(
                        f"Processing entry {i} with dateadded='{ioc.first_seen}'"
                    )

                # skip entry if newer events already processed in the past
                if last_processed_entry > ioc.first_seen.timestamp():
                    continue

                # update the running max
                last_processed_entry_running_max = max(
                    ioc.first_seen.timestamp(),
                    last_processed_entry_running_max,
                )

                if not self.threatfox_import_offline:
                    if not ioc.last_seen or ioc.last_seen < now_dt:
                        self.helper.log_info(f"Skipping offline IOC: {ioc.value}")
                        continue

                # An IOC that cannot be converted must not fail the run: the
                # checkpoint would not move and the same IOC would fail again
                # on every run.
                try:
                    bundle_objects.extend(list(self.process_row(ioc)))
                except (ValueError, stix2.exceptions.STIXError) as err:
                    self.helper.connector_logger.warning(
                        "A ThreatFox IOC cannot be converted and will be ignored",
                        meta={"id": ioc.id, "error": repr(err)},
                    )

            bundle = stix2.Bundle(
                objects=bundle_objects,
                allow_custom=True,
            ).serialize()

            self.helper.log_debug(bundle)
            if "objects" in bundle:
                self.helper.send_stix2_bundle(
                    bundle,
                    work_id=work_id,
                )

        except ProviderApiError as err:
            # No community Auth-Key to fall back to: the message (no secret in
            # it) tells the operator what to check.
            self.helper.connector_logger.error(
                "Spamhaus commercial API failed", meta={"error": str(err)}
            )
            self.helper.api.work.to_processed(work_id, str(err), in_error=True)
            return False
        except Exception:  # pylint:disable=broad-exception-caught
            # Keep `last_run` unchanged so the next loop retries instead of
            # waiting a full interval, and report the work as failed.
            self.helper.log_error(traceback.format_exc())
            self.helper.api.work.to_processed(
                work_id, "Connector run failed, see connector logs", in_error=True
            )
            return False

        # The community export only covers the recent window. After a fallback,
        # keep the checkpoint of the commercial API, otherwise the next healthy
        # commercial run would start after entries that neither source imported.
        if self.csv_fallback_used:
            last_processed_entry_running_max = last_processed_entry

        # Store the current timestamp as a last run
        message = f"Connector successfully run, storing last_run as {now_ts}"
        self.helper.log_info(message)
        self.helper.set_state(
            {
                "last_run": now_ts,
                "last_processed_entry": last_processed_entry_running_max,
            }
        )
        self.helper.api.work.to_processed(work_id, message)
        return True

    def fetch_rows(
        self, last_processed_entry: float, now_dt: datetime
    ) -> Iterator[FeedRow]:
        """Yield the IOCs to import, from Spamhaus (commercial mode) or abuse.ch.

        When the commercial mode fails and a community Auth-Key is configured,
        the community export is used instead, with a warning. Without an
        Auth-Key the error propagates and fails the run.
        """

        if self.spamhaus_client is not None:
            try:
                rows = self.fetch_spamhaus_rows(last_processed_entry, now_dt)
            except ProviderApiError as err:
                if not self.community_fallback:
                    raise
                self.helper.connector_logger.warning(
                    "Spamhaus commercial API failed, falling back to the "
                    "community abuse.ch Auth-Key",
                    meta={"error": str(err)},
                )
                self.csv_fallback_used = True
            else:
                yield from rows
                return

        yield from self.fetch_csv_rows()

    def fetch_spamhaus_rows(
        self, last_processed_entry: float, now_dt: datetime
    ) -> List[FeedRow]:
        """Read every page of `GET /threatfox/v1/iocs` since the checkpoint.

        The pages are read in full before any row is returned, so a failure in
        the middle falls back to the community export without a partial import.
        """

        if last_processed_entry:
            since = datetime.fromtimestamp(last_processed_entry, UTC)
        else:
            since = now_dt - SPAMHAUS_FIRST_RUN_WINDOW
        self.helper.connector_logger.info(
            "Fetching Threat Fox IOCs from Spamhaus",
            meta={"since": since.strftime(RFC3339_UTC)},
        )

        rows: List[FeedRow] = []
        for page in self.spamhaus_client.paginate(
            SPAMHAUS_IOCS_PATH,
            params={"since": since.strftime(RFC3339_UTC)},
            page_size=SPAMHAUS_PAGE_SIZE,
        ):
            for item in page:
                # A bad item must not fail the run: it would fail again on
                # every retry for as long as it stays in the feed.
                try:
                    rows.append(FeedRow.from_api(item))
                except (AttributeError, KeyError, TypeError, ValueError) as err:
                    # `item` may not be a dict (null, string...): no `.get`.
                    item_id = item.get("id") if isinstance(item, dict) else None
                    self.helper.connector_logger.warning(
                        "A Spamhaus IOC cannot be parsed and will be ignored",
                        meta={"id": item_id, "error": repr(err)},
                    )
        return rows

    def fetch_csv_rows(self) -> Iterator[FeedRow]:
        """Yield the IOCs of the community CSV export."""

        csv.register_dialect(
            "custom",
            delimiter=",",
            quotechar='"',
            skipinitialspace=True,
        )
        csv_reader = csv.reader(self.download_csv(), dialect="custom")
        for i, row in enumerate(csv_reader):
            if len(row) > 15:
                self.helper.log_info(
                    f"The csv line is badly formatted and will be ignored.(line: {i}, data: {row})"
                )
                continue
            # A bad row must not fail the run: it would fail again on
            # every retry for as long as it stays in the export.
            try:
                yield FeedRow(row)
            except (IndexError, ValueError) as err:
                self.helper.connector_logger.warning(
                    "The csv line cannot be parsed and will be ignored",
                    meta={"line": i, "error": str(err), "data": row},
                )

    def download_csv(self) -> Iterable[str]:
        """
        Download the csv_url, and if zipped, extract `full.csv` otherwise
        treat the response as the csv itself. Return the non-commented lines
        as a generator.
        """

        self.helper.log_info("Fetching Threat Fox dataset")
        # The export URL contains the Auth-Key, and some urlopen errors
        # (InvalidURL, unknown url type) quote it. Re-raise with `from None`
        # instead of `from err`: chaining would print the original message,
        # and so the key, in the logged traceback (see "Use `from None`
        # intentionally, to remove sensitive values" in
        # connectors-sdk/docs/HOW_TO_Handle_errors_in_connectors.md).
        try:
            with urllib.request.urlopen(
                self.threatfox_csv_url,
                context=ssl.create_default_context(),
            ) as response:
                data: bytes = response.read()
        except urllib.error.HTTPError as err:
            raise ThreatFoxDownloadError(
                f"ThreatFox export download failed: HTTP {err.code} {err.reason}"
            ) from None
        except urllib.error.URLError as err:
            raise ThreatFoxDownloadError(
                f"ThreatFox export download failed: {err.reason}"
            ) from None
        except (http.client.InvalidURL, ValueError) as err:
            raise ThreatFoxDownloadError(
                f"ThreatFox export URL is invalid ({type(err).__name__}): check "
                "THREATFOX_AUTH_KEY or THREATFOX_CSV_URL for spaces or "
                "unexpected characters"
            ) from None
        except Exception as err:  # pylint:disable=broad-exception-caught
            raise ThreatFoxDownloadError(
                f"ThreatFox export download failed ({type(err).__name__})"
            ) from None

        try:
            zipped_file = io.BytesIO(data)
            with zipfile.ZipFile(zipped_file, "r") as zip_ref:
                with zip_ref.open("full.csv") as full_file:
                    csv_data = full_file.read()
        except zipfile.BadZipFile:
            # Treat as an unzipped CSV from /recent/
            csv_data = data

        for line in csv_data.decode("utf-8").splitlines():
            if line.startswith("#"):
                continue
            yield line

    def process_row(self, ioc: FeedRow) -> Iterable[Dict]:
        """Process the IOC record and generate SCO/SDO/SRO objects."""

        stix_observable, stix_indicator = self.process_row_observable(ioc)
        if stix_observable:
            yield stix_observable
        if stix_indicator:
            yield stix_indicator

        # Don't create malware if the source doesn't exist
        if stix_observable is None:
            return

        stix_malware = self.process_row_malware(ioc)
        if stix_malware:
            yield stix_malware

        if stix_indicator and stix_observable:
            yield self.create_relationship(stix_indicator, "based-on", stix_observable)

        if stix_indicator and stix_malware:
            yield self.create_relationship(stix_indicator, "indicates", stix_malware)

    def process_row_observable(
        self, ioc: FeedRow
    ) -> Tuple[Optional[Observable], Optional[stix2.Indicator]]:
        """Process the IOC record and return an observable and indicator"""

        description = None
        if ioc.type == "ip:port":
            ioc.value, port = ioc.value.split(":", maxsplit=1)
            description = f"Traffic seen on port {port}"
            pattern_value = _value_pattern("ipv4-addr:value", ioc.value)
            indicator_type = "ipv4"
            observable_type = "IPv4-Addr"
            stix_observable = stix2.IPv4Address(
                value=ioc.value,
                object_marking_refs=[stix2.TLP_WHITE],
                custom_properties={
                    "created_by_ref": self.identity["standard_id"],
                    "x_opencti_description": description,
                    "x_opencti_labels": ioc.tags,
                    "x_opencti_score": (
                        self.x_opencti_score_ip or self.default_x_opencti_score
                    ),
                },
            )
        elif ioc.type == "domain":
            pattern_value = _value_pattern("domain-name:value", ioc.value)
            indicator_type = "domain"
            observable_type = "Domain-Name"
            stix_observable = stix2.DomainName(
                value=ioc.value,
                object_marking_refs=[stix2.TLP_WHITE],
                custom_properties={
                    "created_by_ref": self.identity["standard_id"],
                    "x_opencti_description": description,
                    "x_opencti_labels": ioc.tags,
                    "x_opencti_score": (
                        self.x_opencti_score_domain or self.default_x_opencti_score
                    ),
                },
            )
        elif ioc.type == "url":
            pattern_value = _value_pattern("url:value", ioc.value)
            indicator_type = "url"
            observable_type = "Url"
            stix_observable = stix2.URL(
                value=ioc.value,
                object_marking_refs=[stix2.TLP_WHITE],
                custom_properties={
                    "created_by_ref": self.identity["standard_id"],
                    "x_opencti_description": description,
                    "x_opencti_labels": ioc.tags,
                    "x_opencti_score": (
                        self.x_opencti_score_url or self.default_x_opencti_score
                    ),
                },
            )
        elif ioc.type == "md5_hash":
            pattern_value = _value_pattern("file:hashes.MD5", ioc.value)
            indicator_type = "md5"
            observable_type = "StixFile"
            stix_observable = stix2.File(
                hashes={"MD5": ioc.value},
                object_marking_refs=[stix2.TLP_WHITE],
                custom_properties={
                    "created_by_ref": self.identity["standard_id"],
                    "x_opencti_description": description,
                    "x_opencti_labels": ioc.tags,
                    "x_opencti_score": (
                        self.x_opencti_score_hash or self.default_x_opencti_score
                    ),
                },
            )
        elif ioc.type == "sha1_hash":
            pattern_value = _value_pattern("file:hashes.SHA1", ioc.value)
            indicator_type = "sha1"
            observable_type = "StixFile"
            stix_observable = stix2.File(
                hashes={"SHA-1": ioc.value},
                object_marking_refs=[stix2.TLP_WHITE],
                custom_properties={
                    "created_by_ref": self.identity["standard_id"],
                    "x_opencti_description": description,
                    "x_opencti_labels": ioc.tags,
                    "x_opencti_score": (
                        self.x_opencti_score_hash or self.default_x_opencti_score
                    ),
                },
            )
        elif ioc.type == "sha256_hash":
            pattern_value = _value_pattern("file:hashes.'SHA-256'", ioc.value)
            indicator_type = "sha256"
            observable_type = "StixFile"
            stix_observable = stix2.File(
                hashes={"SHA-256": ioc.value},
                object_marking_refs=[stix2.TLP_WHITE],
                custom_properties={
                    "created_by_ref": self.identity["standard_id"],
                    "x_opencti_description": description,
                    "x_opencti_labels": ioc.tags,
                    "x_opencti_score": (
                        self.x_opencti_score_hash or self.default_x_opencti_score
                    ),
                },
            )
        else:
            self.helper.log_warning(f"Unrecognized ioc_type: {ioc.type}")
            return None

        # Check if we have an external reference
        if validators.url(ioc.reference):
            ext_refs = [
                stix2.ExternalReference(
                    source_name="ThreatFox source reference",
                    url=ioc.reference,
                )
            ]
        else:
            ext_refs = []

        if self.create_indicators:
            try:
                stix_indicator = stix2.Indicator(
                    name=ioc.value,
                    description=description,
                    id=Indicator.generate_id(pattern_value),
                    indicator_types=[indicator_type],
                    pattern_type="stix",
                    pattern=pattern_value,
                    labels=ioc.tags,
                    object_marking_refs=[stix2.TLP_WHITE],
                    created_by_ref=self.identity["standard_id"],
                    confidence=ioc.confidence_level,
                    external_references=ext_refs,
                    custom_properties={
                        "x_opencti_main_observable_type": observable_type,
                        "x_opencti_score": self.get_x_opencti_score(observable_type),
                    },
                )
                self.helper.log_debug(f"Indicator created: {stix_indicator}")
            except InvalidValueError as err:
                if err.prop_name != "pattern":
                    raise
                # Skip only the indicator, the observable is still imported.
                self.helper.connector_logger.warning(
                    "Invalid STIX pattern, indicator skipped",
                    meta={"id": ioc.id, "pattern": pattern_value, "error": str(err)},
                )
                stix_indicator = None
        else:
            stix_indicator = None

        return stix_observable, stix_indicator

    def process_row_malware(self, ioc: FeedRow) -> stix2.Malware:
        """Process the IOC record and generate a malware SDO"""

        if not ioc.malware_printable:
            return None

        if ioc.threat_type == "botnet_cc":
            malware_types = ["Bot"]
        elif ioc.threat_type == "payload_delivery":
            malware_types = ["dropper"]
        else:
            malware_types = None

        # Create the malware object
        stix_malware = stix2.Malware(
            id=Malware.generate_id(ioc.fk_malware),
            name=ioc.fk_malware,
            aliases=ioc.malware_aliases,
            created_by_ref=self.identity["standard_id"],
            object_marking_refs=[stix2.TLP_WHITE],
            confidence=ioc.confidence_level,
            description=f"Threat: {ioc.fk_malware}\nReporter: {ioc.reporter}",
            is_family=False,
            labels=ioc.tags,
            malware_types=malware_types,
        )
        self.helper.log_debug(f"Malware object created: {stix_malware}")

        return stix_malware

    def create_relationship(
        self,
        source: Observable,
        rel_type: str,
        target: Observable,
    ) -> stix2.Relationship:
        """Create a relationship between two objects"""

        stix_rel = stix2.Relationship(
            id=StixCoreRelationship.generate_id(rel_type, source.id, target.id),
            source_ref=source.id,
            target_ref=target.id,
            relationship_type=rel_type,
            created_by_ref=self.identity["standard_id"],
            object_marking_refs=[stix2.TLP_WHITE],
        )
        self.helper.log_debug(f"Relationship created: {source.id} -> {target.id}")

        return stix_rel


# pylint:disable=too-many-instance-attributes
@dataclass(init=False)
class FeedRow:
    """ThreatFox csv row"""

    first_seen: datetime
    id: str
    value: str
    type: str
    threat_type: str
    fk_malware: str
    malware_aliases: List[str]
    malware_printable: str
    last_seen: Union[datetime, None]
    confidence_level: int
    reference: str
    tags: List[str]
    anonymous: bool
    reporter: str

    @classmethod
    def from_api(cls, item: Dict[str, Any]) -> "FeedRow":
        """Build a row from an item of the Spamhaus `GET /threatfox/v1/iocs`.

        The item is turned into the CSV columns, so both sources share the same
        normalization (aliases, unknown malware, tags...).

        Raises:
            KeyError: A required field is missing (`id`, `ioc`, `ioc_type`,
                `first_seen`).
            ValueError: A date or the confidence is not valid, or `ioc` is not a
                string.
        """

        def utc_text(value: Optional[str]) -> str:
            if not value:
                return ""
            moment = datetime.fromisoformat(value)
            if moment.tzinfo is not None:
                moment = moment.astimezone(UTC)
            return moment.strftime("%Y-%m-%d %H:%M:%S")

        if not isinstance(item["ioc"], str):
            raise ValueError(f"`ioc` is not a string: {item['ioc']!r}")

        tags = item.get("tags") or []
        if not isinstance(tags, str):
            tags = ",".join(str(tag) for tag in tags)

        return cls(
            (
                utc_text(item["first_seen"]),
                str(item["id"]),
                item["ioc"],
                item["ioc_type"],
                item.get("threat_type") or "",
                item.get("malware") or "unknown",
                item.get("malware_alias") or "",
                item.get("malware_printable")
                or item.get("malware")
                or "Unknown malware",
                utc_text(item.get("last_seen")),
                str(item.get("confidence_level") or 0),
                str(bool(item.get("is_compromised"))),
                item.get("reference") or "",
                tags,
                "1" if item.get("reporter") == "anonymous" else "0",
                item.get("reporter") or "",
            )
        )

    def __init__(self, row: Tuple) -> None:
        """Initializer"""

        first_seen = row[0]
        self.first_seen = datetime.strptime(first_seen, "%Y-%m-%d %H:%M:%S")
        self.first_seen = self.first_seen.replace(tzinfo=UTC)

        self.id = row[1]
        self.value = row[2]
        self.type = row[3]
        self.threat_type = row[4]
        self.fk_malware = row[5]
        self.malware_aliases = list(filter(None, row[6].split(",")))
        self.malware_printable = row[7]

        if self.malware_aliases == ["None"]:
            self.malware_aliases = []

        if self.fk_malware == "unknown":
            self.fk_malware = ""

        if self.malware_printable == "Unknown malware":
            self.malware_printable = ""
        else:
            self.malware_aliases.insert(0, self.malware_printable)

        last_seen = row[8]
        if last_seen:
            self.last_seen = datetime.strptime(last_seen, "%Y-%m-%d %H:%M:%S")
            self.last_seen = self.last_seen.replace(tzinfo=UTC)
        else:
            self.last_seen = None

        self.confidence_level = int(row[9])
        self.is_compromised = str(row[10]).lower() == "true"
        self.reference = row[11]

        if self.reference == "None":
            self.reference = ""

        self.tags = list(filter(None, row[12].split(",")))

        if self.threat_type:
            self.tags.insert(0, self.threat_type)

        self.anonymous = bool(int(row[13]))
        self.reporter = row[14]


if __name__ == "__main__":
    try:
        ThreatFoxConnector = ThreatFox()
        ThreatFoxConnector.run()
    except Exception:  # pylint:disable=broad-exception-caught
        print(traceback.format_exc())
        time.sleep(10)
        sys.exit(0)
