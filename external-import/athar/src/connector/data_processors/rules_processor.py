"""Synchronize Athar rules as STIX indicators."""

from datetime import datetime, timezone
from typing import Any

from athar_client import AtharClient, Rule, RuleSet
from connector.converter import RuleConverter
from connector.settings import CATEGORIES, ConnectorSettings
from connector.state import ConnectorState
from connector.sync import build_plan
from connector.techniques import TECHNIQUE_NAMES, technique_ids
from connectors_sdk import ApiNotFoundError, BaseDataProcessor


class RulesProcessor(BaseDataProcessor[ConnectorSettings, ConnectorState]):
    """Send the rules that changed since the last synchronized commit."""

    work_name = "Athar rules import"

    def post_init(self) -> None:
        self.client = AtharClient()

    def collect(self) -> dict[str, Any] | None:
        """Return the rule sets to compare, or None when nothing changed."""
        config = self.settings.athar
        commit = self.client.resolve_commit(config.git_ref)
        categories = ",".join(sorted(config.categories))
        # Indicators already imported need their technique links once enabled
        add_links = (
            config.import_attack_patterns and self.state.last_attack_patterns is False
        )
        if (
            commit == self.state.last_commit
            and categories == self.state.last_categories
            and config.import_attack_patterns == self.state.last_attack_patterns
        ):
            self.logger.info("No new Athar commit", meta={"commit": commit})
            return None

        current = self.client.get_rules(commit)
        if not current.rules:
            # Never revoke the whole library because of an unexpected layout
            raise ValueError(f"No rule found in commit {commit}")
        previous = None
        if self.state.last_commit and not add_links:
            previous = self._previous_rules(current, commit)
        return {
            "commit": commit,
            "categories": categories,
            "current": current,
            "previous": previous,
        }

    def _previous_rules(self, current: RuleSet, commit: str) -> RuleSet | None:
        if self.state.last_commit == commit:
            return current
        try:
            return self.client.get_rules(self.state.last_commit)
        except ApiNotFoundError:
            self.logger.warning(
                "Last synchronized commit is gone, importing every rule again",
                meta={"commit": self.state.last_commit},
            )
            return None

    def transform(self, data: dict[str, Any] | None) -> list:
        if data is None:
            return []
        config = self.settings.athar
        current: RuleSet = data["current"]
        self._report(current)

        plan = build_plan(
            current=current,
            categories=config.categories,
            previous=data["previous"],
            previous_categories=(self.state.last_categories or "").split(","),
        )
        converter = RuleConverter(
            tlp_level=config.tlp_level,
            git_ref=config.git_ref,
            import_attack_patterns=config.import_attack_patterns,
            rules=current.rules,
        )
        objects: dict[str, Any] = {}
        for rule in plan.updated:
            self._add(objects, converter, rule)
        # A variant needs its family indicator in the same bundle
        sent = {rule.id for rule in plan.updated}
        for rule in plan.updated:
            family = current.rules.get(rule.family_rule_id or "")
            if family and family.id not in sent and family.is_active:
                if family.category in config.categories:
                    self._add(objects, converter, family)
                    sent.add(family.id)
        now = datetime.now(timezone.utc)
        for rule in plan.revoked:
            self._add(objects, converter, rule, revoked_at=now)

        self.state.last_commit = data["commit"]
        self.state.last_categories = data["categories"]
        self.state.last_attack_patterns = config.import_attack_patterns
        self.logger.info(
            "Athar rules compared",
            meta={"updated": len(plan.updated), "revoked": len(plan.revoked)},
        )
        if not objects:
            return []
        return [converter.author, converter.marking, *objects.values()]

    def _add(
        self,
        objects: dict[str, Any],
        converter: RuleConverter,
        rule: Rule,
        **options: Any,
    ) -> None:
        try:
            converted = converter.convert(rule, **options)
        except Exception as err:
            self.logger.warning(
                "Failed to convert a rule, skipping it",
                meta={"path": rule.path, "error": str(err)},
            )
            return
        for item in converted:
            objects[item.id] = item

    def _report(self, rule_set: RuleSet) -> None:
        for path, error in rule_set.invalid.items():
            self.logger.warning(
                "Invalid rule, skipped", meta={"path": path, "error": error}
            )
        new = sorted({r.category for r in rule_set.rules.values()} - set(CATEGORIES))
        if new:
            self.logger.warning(
                "Athar has categories this connector does not know, not imported",
                meta={"categories": new},
            )
        if not self.settings.athar.import_attack_patterns:
            return
        techniques = {t for r in rule_set.rules.values() for t in technique_ids(r)}
        if unnamed := sorted(techniques - set(TECHNIQUE_NAMES)):
            self.logger.warning(
                "Athar uses techniques this connector cannot name, not imported",
                meta={"techniques": unnamed},
            )
