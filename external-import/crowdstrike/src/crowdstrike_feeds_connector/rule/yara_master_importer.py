"""OpenCTI CrowdStrike YARA master importer module."""

import itertools
from datetime import datetime
from typing import TYPE_CHECKING, Any, Dict, Mapping, NamedTuple, Optional, Tuple, cast

from crowdstrike_feeds_services.client.actors import ActorsAPI
from crowdstrike_feeds_services.client.rules import RulesAPI
from crowdstrike_feeds_services.utils import (
    datetime_to_timestamp,
    timestamp_to_datetime,
)
from crowdstrike_feeds_services.utils.report_fetcher import FetchedReport, ReportFetcher
from crowdstrike_feeds_services.utils.rule_file import (
    RuleFileFormatError,
    describe_download,
    extract_rule_file,
)
from crowdstrike_feeds_services.utils.yara_parser import YaraParser, YaraRule
from pycti import Indicator as PyCTIIndicator
from requests import RequestException
from stix2 import Bundle, Identity, MarkingDefinition
from stix2.exceptions import STIXError

from ..importer import BaseImporter
from .yara_master_builder import YaraRuleBundleBuilder

if TYPE_CHECKING:
    from crowdstrike_feeds_connector import ConnectorSettings
    from pycti import OpenCTIConnectorHelper


class YaraMaster(NamedTuple):
    """YARA Master."""

    rules: list[YaraRule]
    e_tag: Optional[str]
    last_modified: Optional[datetime]


class YaraMasterImporter(BaseImporter):
    """CrowdStrike YARA master importer."""

    _NAME = "Yara"

    _E_TAG = "yara_master_e_tag"
    _LAST_MODIFIED = "yara_master_last_modified"
    _RULE_FILE_NAME = "crowdstrike_intel_yara.yara"

    _KEY_ID = "id"
    _KEY_INDICATOR_PATTERN = "pattern"

    def __init__(
        self,
        config: "ConnectorSettings",
        helper: "OpenCTIConnectorHelper",
        author: Identity,
        tlp_marking: MarkingDefinition,
        report_status: int,
        report_type: str,
        no_file_trigger_import: bool,
        scopes: list[str],
    ) -> None:
        """Initialize CrowdStrike YARA master importer."""
        super().__init__(config, helper, author, tlp_marking)

        self.rules_api_cs = RulesAPI(config, helper)
        self.actors_api_cs = ActorsAPI(config, helper)

        self.report_status = report_status
        self.report_type = report_type
        self.no_file_trigger_import = no_file_trigger_import
        self.scopes = scopes
        self.include_reports = "report" in scopes

        self.report_fetcher = ReportFetcher(config, helper, self.no_file_trigger_import)

    def run(self, state: Dict[str, Any]) -> Dict[str, Any]:
        """Run importer."""
        self._info("Running YARA master importer with state: {0}...", state)

        # Ignore the Etag, see the comment below.
        # e_tag = state.get(self._E_TAG)

        last_modified = state.get(self._LAST_MODIFIED)
        if last_modified is not None:
            last_modified = timestamp_to_datetime(last_modified)

        # XXX: Using Etag and Last-Modified results in HTTP 500.
        # yara_master = self._fetch_yara_master(e_tag, last_modified)
        yara_master = self._fetch_yara_master()

        if yara_master is None:
            return state

        latest_e_tag = yara_master.e_tag
        latest_last_modified = yara_master.last_modified

        if (
            last_modified is not None
            and latest_last_modified is not None
            and last_modified >= latest_last_modified
        ):
            self._info("YARA master not modified, skipping...")
            return state

        yara_rules = yara_master.rules
        yara_rule_count = len(yara_rules)

        self._info(
            "YARA master with {0} rules...",
            yara_rule_count,
        )

        new_yara_rules = self._update_existing(yara_rules)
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
            failed = self._process_yara_rule_group(yara_rule_group)
            failed_count += failed

        success_count = new_yara_rule_count - failed_count

        self._info(
            "YARA master importer completed (imported: {0}, total: {1}, e_tag: {2}, last_modified: {3})",  # noqa: E501
            success_count,
            new_yara_rule_count,
            latest_e_tag,
            latest_last_modified,
        )

        self._clear_report_fetcher_cache()

        new_state: Dict[str, Any] = {}

        if latest_e_tag is not None:
            new_state[self._E_TAG] = latest_e_tag

        if latest_last_modified is not None:
            new_state[self._LAST_MODIFIED] = datetime_to_timestamp(latest_last_modified)

        return new_state

    def _clear_report_fetcher_cache(self) -> None:
        self._info("Clearing report fetcher cache...")
        self.report_fetcher.clear_cache()

    def _fetch_yara_master(
        self, e_tag: Optional[str] = None, last_modified: Optional[datetime] = None
    ) -> YaraMaster | None:
        download = self._fetch_latest_yara_master(
            e_tag=e_tag, last_modified=last_modified
        )

        if isinstance(download, dict):
            self._error(
                "Failed to retrieve YARA master from CrowdStrike (ignored). e_tag={0}, last_modified={1}, response={2}",
                e_tag,
                last_modified,
                download,
            )
            return None

        rules = self._parse_download(download)
        return YaraMaster(
            rules=rules,
            e_tag=None,
            last_modified=None,
        )

    def _fetch_latest_yara_master(
        self, e_tag: Optional[str] = None, last_modified: Optional[datetime] = None
    ) -> bytes | dict[str, Any]:
        rule_set_type = "yara-master"

        kwargs: Dict[str, Any] = {}
        if e_tag is not None:
            kwargs["e_tag"] = e_tag
        if last_modified is not None:
            kwargs["last_modified"] = last_modified

        return cast(
            bytes | dict[str, Any],
            self.rules_api_cs.get_latest_rule_file(rule_set_type, **kwargs),
        )

    def _parse_download(self, download: bytes) -> list[YaraRule]:
        yara_str = extract_rule_file(download, self._RULE_FILE_NAME)
        rules = self._parse_yara_rules(yara_str)
        if not rules:
            # An empty body or a proxy error page decodes as text but holds
            # no rule: fail the work instead of reporting an empty success.
            raise RuleFileFormatError(
                f"No YARA rule in the download ({describe_download(download)})"
            )
        return rules

    @staticmethod
    def _parse_yara_rules(yara_rules: str) -> list[YaraRule]:
        return YaraParser.parse(yara_rules)

    def _update_existing(self, yara_rules: list[YaraRule]) -> list[YaraRule]:
        """Update YARA rules if they already exists in the OpenCTI."""
        new_yara_rules = []

        updated = 0
        not_updated = 0

        for yara_rule in yara_rules:
            rule_updated = self._try_updating(yara_rule)
            if rule_updated is None:
                new_yara_rules.append(yara_rule)
            else:
                if rule_updated:
                    updated += 1
                else:
                    not_updated += 1

        existing = updated + not_updated

        self._info("Updated {0} of {1} existing YARA rules", updated, existing)

        return new_yara_rules

    def _try_updating(self, yara_rule: YaraRule) -> Optional[bool]:
        """Try updating YARA rule if it already exists in the OpenCTI."""
        name = yara_rule.name

        # The standard ID of an Indicator comes from its pattern only. If an
        # Indicator already holds this exact rule, the rule is up to date, even
        # when another Indicator with the same name holds an older version of
        # it. Updating the pattern of that other Indicator would give it the
        # same standard ID, and OpenCTI rejects such an update as a duplicate.
        if self._fetch_indicator_by_pattern(yara_rule.rule) is not None:
            self._info("Rule '{0}' already up to date", name)
            return False

        existing_rule = self._find_rule_by_name(name)
        if existing_rule is None:
            return None

        return self._update_if_needed(yara_rule, existing_rule)

    @staticmethod
    def _group_yara_rules_by_report(
        yara_rules: list[YaraRule],
    ) -> list[Tuple[str, list[YaraRule]]]:
        def _key_func(item: YaraRule) -> str:
            reports = item.reports
            if reports:
                sorted_reports = sorted(reports)
                return "_".join(sorted_reports)
            return ""

        groups = []
        sorted_yara_rules = sorted(yara_rules, key=_key_func)
        for key, group in itertools.groupby(sorted_yara_rules, key=_key_func):
            groups.append((key, list(group)))
        return groups

    def _process_yara_rule_group(
        self, yara_rule_group: Tuple[str, list[YaraRule]]
    ) -> int:
        group = yara_rule_group[0]
        self._info("Processing YARA rule group '{0}'...", group)

        yara_rules = yara_rule_group[1]
        total_count = len(yara_rules)

        failed_count = 0

        for yara_rule in yara_rules:
            fetched_reports: list[FetchedReport] = []
            if self.include_reports:
                fetched_reports = self._get_reports_by_code(yara_rule.reports)

            yara_rule_bundle = self._create_yara_rule_bundle(yara_rule, fetched_reports)
            if yara_rule_bundle is None:
                failed_count += 1
                continue
            # with open(f"yara_rule_bundle_{yara_rule.name}.json", "w") as f:
            #     f.write(yara_rule_bundle.serialize(pretty=True))

            self._send_bundle(yara_rule_bundle)

        success_count = total_count - failed_count

        self._info(
            "Completed processing YARA rule group '{0}' (imported: {1}, total: {2})",
            group,
            success_count,
            total_count,
        )

        return failed_count

    def _update_if_needed(
        self, new_rule: YaraRule, existing_rule: Tuple[str, YaraRule]
    ) -> bool:
        new_rule_name = new_rule.name
        indicator_id, current_rule = existing_rule
        if self._needs_updating(current_rule, new_rule):
            # A rule renamed with another case (Crowdstrike_ to CrowdStrike_)
            # also renames its Indicator.
            new_name = new_rule_name if current_rule.name != new_rule_name else None
            updated = self._update_indicator(indicator_id, new_rule.rule, new_name)
            if updated:
                self._info("Rule '{0}' ({1}) updated", new_rule_name, indicator_id)
            else:
                self._warning(
                    "Rule '{0}' ({1}) not updated", new_rule_name, indicator_id
                )
            return updated
        else:
            self._info("Not updating rule '{0}' ({1})", new_rule_name, indicator_id)
            return False

    def _find_rule_by_name(self, name: str) -> Optional[Tuple[str, YaraRule]]:
        indicator = self._fetch_indicator_by_name(name)
        if indicator is None:
            return None

        indicator_id = indicator.get(self._KEY_ID)
        if indicator_id is None or not indicator_id:
            self._error("Indicator '{0}' without ID", name)
            return None

        indicator_pattern = indicator.get(self._KEY_INDICATOR_PATTERN)
        if indicator_pattern is None or not indicator_pattern:
            self._error("Indicator '{0}' without pattern", name)
            return None

        rules = YaraParser.parse(indicator_pattern)

        if not rules:
            self._error("Indicator '{0}' pattern without YARA rules", name)
            return None

        if len(rules) > 1:
            self._error(
                "Indicator '{0}' pattern contains more than one YARA rules", name
            )
            return None

        return indicator_id, rules[0]

    def _fetch_indicator_by_pattern(self, pattern: str) -> Optional[Mapping[str, Any]]:
        return self.helper.api.indicator.read(id=PyCTIIndicator.generate_id(pattern))

    def _fetch_indicator_by_name(self, name: str) -> Optional[Mapping[str, Any]]:
        values = [name]
        filters = {
            "mode": "and",
            "filters": [{"key": "name", "values": values, "operator": "eq"}],
            "filterGroups": [],
        }
        return self.helper.api.indicator.read(filters=filters)

    def _needs_updating(self, current_rule: YaraRule, new_rule: YaraRule) -> bool:
        # The name filter of OpenCTI ignores the case.
        if current_rule.name.lower() != new_rule.name.lower():
            self._error(
                "Current ({0}) and new ({1}) YARA rules names do no match",
                current_rule.name,
                new_rule.name,
            )
            return False

        self._info(
            "Current rule last modified '{0}, new rule last modified '{1}''",
            current_rule.last_modified,
            new_rule.last_modified,
        )

        if new_rule.last_modified > current_rule.last_modified:
            return True

        return False

    def _update_indicator(
        self, indicator_id: str, new_pattern: str, new_name: Optional[str]
    ) -> bool:
        field_patch = [{"key": self._KEY_INDICATOR_PATTERN, "value": new_pattern}]
        if new_name is not None:
            field_patch.append({"key": "name", "value": new_name})
        try:
            updated = self.helper.api.stix_domain_object.update_field(
                id=indicator_id, input=field_patch
            )
        except ValueError as err:
            # OpenCTI rejects the update, for example as a duplicate: skip this
            # rule so that the other rules are still processed.
            self._warning("Indicator '{0}' update rejected: {1}", indicator_id, err)
            return False
        if updated is None:
            return False
        return updated.get(self._KEY_ID) == indicator_id

    def _get_reports_by_code(self, codes: list[str]) -> list[FetchedReport]:
        try:
            return self.report_fetcher.get_by_codes(codes)
        except RequestException as e:
            self._error("Failed to fetch reports {0}: {1}", codes, e)
            return []

    def _create_yara_rule_bundle(
        self, rule: YaraRule, reports: list[FetchedReport]
    ) -> Optional[Bundle]:
        author = self.author
        source_name = self._source_name()
        object_marking_refs = [self.tlp_marking]
        confidence_level = self._confidence_level()
        report_status = self.report_status
        report_type = self.report_type

        bundle_builder = YaraRuleBundleBuilder(
            self.config,
            self.helper,
            rule,
            author,
            source_name,
            object_marking_refs,
            confidence_level,
            report_status,
            report_type,
            reports,
            scopes=self.scopes,
        )

        try:
            return bundle_builder.build()
        except STIXError as e:
            self._error(
                "Failed to build YARA rule bundle for '{0}': {1}",
                rule.name,
                e,
            )
            return None
