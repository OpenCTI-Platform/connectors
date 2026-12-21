"""Kaspersky Master YARA importer module."""

import itertools
from datetime import datetime
from typing import Any, Dict, List, Mapping, Optional, Tuple

from kaspersky.client import KasperskyClient
from kaspersky.importer import BaseImporter
from kaspersky.master_yara.builder import YaraRuleGroupBundleBuilder
from kaspersky.models import Yara, YaraRule
from kaspersky.report_identity import ReportIdentity, ReportIdentityResolver
from kaspersky.utils import (
    YaraRuleUpdater,
    convert_yara_rules_to_yara_model,
    datetime_to_timestamp,
    datetime_utc_now,
    is_current_weekday_before_datetime,
    timestamp_to_datetime,
)
from pycti import OpenCTIConnectorHelper
from stix2 import Bundle, Identity, MarkingDefinition
from stix2.exceptions import STIXError


class MasterYaraImporter(BaseImporter):
    """Kaspersky Master YARA importer."""

    _LATEST_MASTER_YARA_TIMESTAMP = "latest_master_yara_timestamp"
    # Shared with the Master IoC importer, so both scopes give the same date to
    # a report that matches no publication.
    _MASTER_REPORT_PUBLISHED = "master_report_published"

    def __init__(
        self,
        helper: OpenCTIConnectorHelper,
        client: KasperskyClient,
        author: Identity,
        tlp_marking: MarkingDefinition,
        master_yara_fetch_weekday: Optional[int],
        master_yara_include_report: bool,
        master_yara_report_type: str,
        master_yara_report_status: int,
    ) -> None:
        """Initialize Kaspersky Master YARA importer."""
        super().__init__(helper, client, author, tlp_marking)

        self.master_yara_fetch_weekday = master_yara_fetch_weekday
        self.master_yara_include_report = master_yara_include_report
        self.master_yara_report_type = master_yara_report_type
        self.master_yara_report_status = master_yara_report_status

        self.yara_rule_updater = YaraRuleUpdater(self.helper)

    def run(self, state: Mapping[str, Any]) -> Mapping[str, Any]:
        """Run importer."""
        self._info(
            "Running Kaspersky Master YARA importer (include report: {0})...",
            self.master_yara_include_report,
        )

        latest_master_yara_timestamp = state.get(self._LATEST_MASTER_YARA_TIMESTAMP)
        if latest_master_yara_timestamp is None:
            latest_master_yara_datetime = None
        else:
            latest_master_yara_datetime = timestamp_to_datetime(
                latest_master_yara_timestamp
            )

        master_yara_fetch_weekday = self.master_yara_fetch_weekday
        if master_yara_fetch_weekday is not None:
            if not is_current_weekday_before_datetime(
                master_yara_fetch_weekday, latest_master_yara_datetime
            ):
                self._info("It is not time to fetch the Master YARA yet.")
                return self._create_state(latest_master_yara_datetime)

        yara = self._fetch_master_yara()

        earliest_last_modified_dates = self._get_earliest_last_modified_dates(
            yara.rules
        )
        report_identity_resolver = ReportIdentityResolver(
            self.helper, self.client, state.get(self._MASTER_REPORT_PUBLISHED)
        )

        yara_rules = yara.rules
        yara_rule_count = len(yara_rules)

        self._info(
            "Master YARA with {0} rules...",
            yara_rule_count,
        )

        new_yara_rules = self.yara_rule_updater.update_existing(yara.rules)
        new_yara_rule_count = len(new_yara_rules)

        self._info(
            "{0} new YARA rules...",
            new_yara_rule_count,
        )

        grouped_yara_rules = self._group_yara_rules_by_report(new_yara_rules)
        group_count = len(grouped_yara_rules)

        self._info(
            "{0} YARA rule groups...",
            group_count,
        )

        for group, rules in grouped_yara_rules:
            self._info("YARA rule group: ({0}) {1}", len(rules), group)

        failed_count = 0

        for yara_rule_group in grouped_yara_rules:
            report_identity = None
            if self.master_yara_include_report and yara_rule_group[0]:
                report_identity = report_identity_resolver.resolve(
                    yara_rule_group[0],
                    earliest_last_modified_dates.get(yara_rule_group[0]),
                )
                # The bundle is sent before the state is stored: keep the pinned
                # dates if the run fails later.
                self.recoverable_state = {
                    self._MASTER_REPORT_PUBLISHED: report_identity_resolver.pinned_dates
                }
            result = self._process_yara_rule_group(yara_rule_group, report_identity)
            if not result:
                failed_count += 1

        success_count = group_count - failed_count

        self._info(
            "Kaspersky Master YARA importer completed (imported: {0}, total: {1})",
            success_count,
            group_count,
        )

        state = dict(self._create_state(datetime_utc_now()))
        state[self._MASTER_REPORT_PUBLISHED] = report_identity_resolver.pinned_dates
        return state

    @classmethod
    def _create_state(cls, latest_datetime: Optional[datetime]) -> Mapping[str, Any]:
        if latest_datetime is None:
            return {}

        return {
            cls._LATEST_MASTER_YARA_TIMESTAMP: datetime_to_timestamp(latest_datetime)
        }

    def _fetch_master_yara(self) -> Yara:
        report_group = "apt"
        master_yara = self.client.get_master_yara(report_group)
        return convert_yara_rules_to_yara_model(master_yara, imports_at_top=True)

    @staticmethod
    def _get_report_key(yara_rule: YaraRule) -> str:
        if yara_rule.report is not None:
            return yara_rule.report.strip()
        return ""

    @classmethod
    def _group_yara_rules_by_report(
        cls,
        yara_rules: List[YaraRule],
    ) -> List[Tuple[str, List[YaraRule]]]:
        groups = []
        sorted_yara_rules = sorted(yara_rules, key=cls._get_report_key)
        for key, group in itertools.groupby(sorted_yara_rules, key=cls._get_report_key):
            groups.append((key, list(group)))
        return groups

    @classmethod
    def _get_earliest_last_modified_dates(
        cls,
        yara_rules: List[YaraRule],
    ) -> Mapping[str, datetime]:
        earliest_dates: Dict[str, datetime] = {}
        for yara_rule in yara_rules:
            last_modified = yara_rule.last_modified
            if last_modified is None:
                continue

            report = cls._get_report_key(yara_rule)
            current = earliest_dates.get(report)
            if current is None or last_modified < current:
                earliest_dates[report] = last_modified
        return earliest_dates

    def _process_yara_rule_group(
        self,
        yara_rule_group: Tuple[str, List[YaraRule]],
        report_identity: Optional[ReportIdentity],
    ) -> bool:
        self._info("Processing YARA rule group {0}...", yara_rule_group[0])

        yara_rule_group_bundle = self._create_yara_rule_group_bundle(
            yara_rule_group, report_identity
        )
        if yara_rule_group_bundle is None:
            return False

        # with open(f"yara_rule_group_bundle_{yara_rule_group[0]}.json", "w") as f:
        #     f.write(yara_rule_group_bundle.serialize(pretty=True))

        self._send_bundle(yara_rule_group_bundle)

        return True

    def _create_yara_rule_group_bundle(
        self,
        yara_rule_group: Tuple[str, List[YaraRule]],
        report_identity: Optional[ReportIdentity],
    ) -> Optional[Bundle]:
        author = self.author
        object_markings = [self.tlp_marking]
        source_name = self._source_name()
        confidence_level = self._confidence_level()
        include_report = self.master_yara_include_report
        report_type = self.master_yara_report_type
        report_status = self.master_yara_report_status

        bundle_builder = YaraRuleGroupBundleBuilder(
            yara_rule_group[0],
            yara_rule_group[1],
            author,
            object_markings,
            source_name,
            confidence_level,
            include_report,
            report_type,
            report_status,
            report_identity.published if report_identity is not None else None,
            report_name=report_identity.name if report_identity is not None else None,
        )

        try:
            return bundle_builder.build()
        except STIXError as e:
            self.helper.metric.inc("error_count")
            self._error(
                "Failed to build YARA rule bundle for '{0}': {1}",
                yara_rule_group[0],
                e,
            )
            return None
