import sys
from datetime import datetime, timezone
from typing import Optional

import stix2
from connectors_sdk import (
    DataNotFoundError,
    OctiUnreachableError,
    ProviderApiError,
    report_connector_errors,
)
from pycti import Identity as pyctiIdentity
from pycti import MarkingDefinition, OpenCTIConnectorHelper
from stix2 import Identity
from teamt5_connector.base_handler import BaseHandler, bundle_ref_key
from teamt5_connector.indicator_bundle_handler import IndicatorBundleHandler
from teamt5_connector.report_handler import ReportHandler
from teamt5_connector.settings import ConnectorSettings
from teamt5_services import Teamt5Client


class TeamT5Connector:

    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        """
        Initialize the Connector with necessary configurations
        """

        self.config = config
        self.helper = helper
        self.client = Teamt5Client(self.helper, self.config)

        self.author = Identity(
            id=pyctiIdentity.generate_id(self.config.connector.name, "organization"),
            name=self.config.connector.name,
            identity_class="organization",
        )

        self.tlp_ref = self._create_tlp_marking(self.config.teamt5.tlp_level.lower())

        self.report_handler = ReportHandler(
            self.client, helper, config, self.author, self.tlp_ref
        )
        self.indicator_bundle_handler = IndicatorBundleHandler(
            self.client, helper, config, self.author, self.tlp_ref
        )

    def _close_work_in_error(self, work_id: Optional[str], err: Exception) -> None:
        """Close the Work left open by a failed run, marking it ``in_error``.

        Without it, a crash mid-run leaves the Work stuck in the "running" state in
        the OpenCTI UI.

        :param work_id: The id of the Work left open, or ``None`` if none is open.
        :param err: The error that stopped the run.
        :raises OctiUnreachableError: The Work cannot be closed.
        """
        if work_id is None:
            return
        try:
            self.helper.api.work.to_processed(
                work_id,
                f"Unhandled exception: {err}",
                in_error=True,
            )
        except Exception as close_err:  # noqa: BLE001
            raise OctiUnreachableError(
                f"Failed to mark work {work_id} as in_error: {close_err}"
            ) from close_err

    def _update_failed_bundles(
        self,
        handler: BaseHandler,
        tracked: dict[str, dict],
        attempted_refs: list[dict],
    ) -> list[dict]:
        """Return the failed bundles of a handler to save in the state after a push.

        A bundle that was pushed leaves the list, a bundle that failed enters it or has
        its number of attempts increased. A bundle that failed
        ``teamt5.bundle_max_retries`` times is given up: an error naming it is reported
        to OpenCTI, and its entry is marked ``given_up``. The entry is kept as long as
        ``last_run`` is held: the next listing returns the bundle again, and without the
        entry it would be retried as a new one.

        :param handler: The handler that has just pushed ``attempted_refs``.
        :param tracked: The failed bundles of the previous runs, by bundle key.
        :param attempted_refs: The bundle references given to ``handler.push_objects``.
        :return: The entries to save: ``{"attempts": <int>, "ref": <bundle reference>}``,
            with ``"given_up": True`` for a bundle that must not be retried.
        """
        attempted_keys = {bundle_ref_key(ref) for ref in attempted_refs}
        # A tracked bundle that was not attempted in this run stays as it is
        failed = {
            key: entry for key, entry in tracked.items() if key not in attempted_keys
        }
        for ref in handler.failed_refs:
            key = bundle_ref_key(ref)
            attempts = tracked.get(key, {}).get("attempts", 0) + 1
            failed[key] = {"attempts": attempts, "ref": ref}
            if attempts < self.config.teamt5.bundle_max_retries:
                continue
            failed[key]["given_up"] = True
            # Creating the error reports it to OpenCTI (see ``connectors_sdk``). The
            # URL stays out of the message: it may be signed.
            ref_id = ref.get("id") or ref.get("alias")
            error = DataNotFoundError(
                f"Giving up on {handler.name} {ref_id} after {attempts} failed attempts"
            )
            self.helper.connector_logger.error(
                "Giving up on a STIX bundle, it will not be retried",
                meta={"handler": handler.name, "error": str(error)},
            )
        return list(failed.values())

    @report_connector_errors
    def process_message(self) -> None:
        """Run one scheduled import of TeamT5 reports and indicator bundles.

        report_connector_errors reports to OpenCTI the errors created during the
        run, including the error that stopped it, re-raised here.
        """
        self.helper.connector_logger.info(f"{self.config.connector.name}: Starting Run")

        # ``work_id`` is created lazily inside the handler loop (one per handler).
        # Tracking the *currently open* Work in the outer scope lets the
        # ``except Exception`` handler below mark it as ``in_error=True`` so a
        # crash mid-run does not leave a Work record stuck in the "running"
        # state in the OpenCTI UI. We reset to ``None`` after every clean
        # ``to_processed`` so we only ever close the Work that was actually
        # left open by the failing handler.
        work_id: Optional[str] = None
        try:
            now = datetime.now(tz=timezone.utc)
            current_state = self.helper.get_state()

            if current_state is not None and "last_run" in current_state:
                last_run = current_state["last_run"]
                self.helper.connector_logger.info(
                    "Connector last run",
                    meta={"last_run_datetime": last_run},
                )
                last_run_timestamp = int(datetime.fromisoformat(last_run).timestamp())

            # If the connector has never run, we should retrieve from the timestamp specified in configs
            else:
                self.helper.connector_logger.info("Connector has never run...")
                last_run_timestamp = int(
                    self.config.teamt5.first_run_retrieval_timestamp
                )

            # ``last_run`` is only advanced when every listing completes:
            # advancing it past a listing that failed would silently skip
            # the TeamT5 items of the pages that were not retrieved. A
            # bundle that fails does not hold ``last_run``: it is saved in
            # the state on its own, and retried on the next runs. Otherwise
            # a single bundle that always fails would hold it forever.
            had_failed_listing = False
            previous_failed_bundles = (current_state or {}).get("failed_bundles", {})
            failed_bundles: dict[str, list[dict]] = {}

            # For each handler (Reports and IOC Bundles) retrieve bundle references and push to OpenCTI
            for handler in [self.report_handler, self.indicator_bundle_handler]:
                self.helper.connector_logger.info(
                    f"Retrieving {handler.name} references from after: {datetime.fromtimestamp(last_run_timestamp)}"
                )
                # The references of the pages retrieved before a failure are kept
                retrieved_bundle_refs = []
                listing_failed = False
                try:
                    for bundle_ref in handler.retrieve_bundle_references(
                        last_run_timestamp
                    ):
                        retrieved_bundle_refs.append(bundle_ref)
                except ProviderApiError as err:
                    # The client already retried the failed request (see
                    # ``RetryingAdapter``): a listing that still fails did not
                    # complete, so the cursor stays where it is — advancing it
                    # would silently skip every bundle that was published after
                    # ``last_run`` but before the page that failed. The
                    # references retrieved so far are still pushed, and the next
                    # handler still runs.
                    self.helper.connector_logger.warning(
                        "Error while retrieving the listing, going on with what was "
                        "retrieved",
                        meta={"handler": handler.name, "error": str(err)},
                    )
                    had_failed_listing = True
                    listing_failed = True

                # The bundles that failed on the previous runs are retried, with
                # the listed reference when the listing returned them again with a
                # URL (the saved one may have expired). After a failed listing the
                # API is likely down: they all wait for the next run, the ones of
                # the retrieved pages included, so that an outage does not use up
                # their attempts.
                tracked = {
                    bundle_ref_key(entry["ref"]): entry
                    for entry in previous_failed_bundles.get(handler.name, [])
                }
                new_refs = []
                relisted_refs = {}
                for ref in retrieved_bundle_refs:
                    key = bundle_ref_key(ref)
                    if key not in tracked:
                        new_refs.append(ref)
                    elif ref.get("stix_url") is not None:
                        relisted_refs[key] = ref
                retry_refs = []
                if not listing_failed:
                    retry_refs = [
                        relisted_refs.get(key, entry["ref"])
                        for key, entry in tracked.items()
                        if not entry.get("given_up")
                    ]
                bundle_refs = new_refs + retry_refs
                still_failed = list(tracked.values())

                if bundle_refs:

                    self.helper.connector_logger.info(
                        f"Retrieval complete. {len(new_refs)} new {handler.name} references found, "
                        f"{len(retry_refs)} failed ones to retry."
                    )
                    work_name = f"Creating {handler.name}s from TeamT5"
                    work_id = self.helper.api.work.initiate_work(
                        self.helper.connect_id, work_name
                    )
                    num_pushed = handler.push_objects(work_id, bundle_refs)
                    push_message = f"Connector Pushed {num_pushed} {handler.name}s"
                    self.helper.connector_logger.info(push_message)
                    # ``in_error=True`` when not every retrieved bundle made
                    # it through (some bundle download / parse failed and was
                    # skipped) so the OpenCTI UI flags the Work red instead
                    # of green-on-failure.
                    self.helper.api.work.to_processed(
                        work_id, push_message, in_error=handler.partial_push
                    )
                    work_id = None
                    still_failed = self._update_failed_bundles(
                        handler, tracked, bundle_refs
                    )

                elif not listing_failed:
                    self.helper.connector_logger.info(f"No new {handler.name}s found")

                if still_failed:
                    failed_bundles[handler.name] = still_failed

            if not had_failed_listing:
                # The next listings start after this run: they will not return the
                # bundles that were given up, which can now be forgotten
                failed_bundles = {
                    name: pending
                    for name, entries in failed_bundles.items()
                    if (pending := [e for e in entries if not e.get("given_up")])
                }

            current_state = self.helper.get_state() or {}
            current_state_datetime = now.isoformat(timespec="seconds")
            new_state = {**current_state, "failed_bundles": failed_bundles}
            if not failed_bundles:
                del new_state["failed_bundles"]
            if had_failed_listing:
                # Keep the previous ``last_run`` value so the next cycle
                # retries the unprocessed window. Log explicitly so the
                # operator can see the cursor was intentionally held.
                self.helper.connector_logger.warning(
                    f"{self.helper.connect_name} connector finished with a failed listing; "
                    "holding last_run at the previous value so the next scheduled run "
                    "retries it.",
                    meta={"previous_last_run": current_state.get("last_run")},
                )
                if new_state != current_state:
                    self.helper.set_state(new_state)
            else:
                new_state["last_run"] = current_state_datetime
                self.helper.set_state(new_state)
                self.helper.connector_logger.info(
                    f"{self.helper.connect_name} connector successfully run, storing last_run as "
                    + current_state_datetime
                )

        except (KeyboardInterrupt, SystemExit):
            self.helper.connector_logger.info(
                "Connector stopped...",
                meta={"connector_name": self.helper.connect_name},
            )
            sys.exit(0)
        except Exception as err:
            self.helper.connector_logger.error(
                "Unexpected error during the run",
                meta={"error": str(err)},
            )
            # A platform partition that caused the failure must not also hide it
            try:
                self._close_work_in_error(work_id, err)
            except OctiUnreachableError as close_err:
                self.helper.connector_logger.warning(
                    "Error while marking the work as in_error",
                    meta={"work_id": work_id, "error": str(close_err)},
                )
            raise

    def _create_tlp_marking(self, level: str) -> stix2.MarkingDefinition:
        """
        Returns a STIX2 Marking Definition corresponding to the TLP level defined
        in the connector's configuration. When ``level`` does not match any of the
        supported labels, the connector logs the misconfiguration and falls back
        to ``TLP:CLEAR`` so the run keeps producing a well-marked bundle instead
        of crashing on a typo.

        :param level: Configured string reflecting the desired TLP level.
        :return: A Marking Definition for the desired TLP Marking.
        """
        mapping = {
            "white": stix2.TLP_WHITE,
            "clear": stix2.MarkingDefinition(
                id=MarkingDefinition.generate_id("TLP", "TLP:CLEAR"),
                definition_type="statement",
                definition={"statement": "custom"},
                custom_properties={
                    "x_opencti_definition_type": "TLP",
                    "x_opencti_definition": "TLP:CLEAR",
                },
            ),
            "green": stix2.TLP_GREEN,
            "amber": stix2.TLP_AMBER,
            "amber+strict": stix2.MarkingDefinition(
                id=MarkingDefinition.generate_id("TLP", "TLP:AMBER+STRICT"),
                definition_type="statement",
                definition={"statement": "custom"},
                custom_properties={
                    "x_opencti_definition_type": "TLP",
                    "x_opencti_definition": "TLP:AMBER+STRICT",
                },
            ),
            "red": stix2.TLP_RED,
        }
        if level not in mapping:
            self.helper.connector_logger.info(
                f"Invalid TLP Marking: {level} defaulting to TLP:CLEAR"
            )
            return mapping["clear"]

        return mapping[level]

    def run(self) -> None:
        self.helper.schedule_iso(
            message_callback=self.process_message,
            duration_period=self.config.connector.duration_period,
        )
