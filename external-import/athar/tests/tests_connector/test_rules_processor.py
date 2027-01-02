from unittest.mock import MagicMock

from conftest import FAMILY_ID, make_rule, make_rule_set, make_settings
from connector import ConnectorState
from connector.data_processors import RulesProcessor
from connectors_sdk import ApiNotFoundError


def make_processor(rule_sets: dict, head: str, state=None, **athar):
    processor = RulesProcessor()
    processor.settings = make_settings(**athar)
    processor.state = state or ConnectorState()
    processor.client = MagicMock()
    processor.client.resolve_commit.return_value = head
    processor.client.get_rules.side_effect = lambda commit: rule_sets[commit]
    return processor


def run(processor):
    return processor.transform(processor.collect())


def indicators(objects):
    return [o for o in objects if type(o).__name__ == "AtharIndicator"]


def test_second_run_on_the_same_commit_sends_nothing():
    processor = make_processor({"a": make_rule_set(make_rule())}, "a")

    assert len(indicators(run(processor))) == 1
    assert processor.state.last_commit == "a"
    assert run(processor) == []
    assert processor.client.get_rules.call_count == 1


def test_withdrawn_rule_is_sent_revoked():
    rule_sets = {
        "a": make_rule_set(make_rule()),
        "b": make_rule_set(make_rule(status="deprecated")),
    }
    processor = make_processor(rule_sets, "a")
    run(processor)
    processor.client.resolve_commit.return_value = "b"

    objects = run(processor)

    assert [i.revoked_at is not None for i in indicators(objects)] == [True]


def test_missing_previous_commit_imports_everything_again():
    processor = make_processor(
        {"b": make_rule_set(make_rule())},
        "b",
        state=ConnectorState(last_commit="gone", last_categories="offensive-tool"),
    )

    def get_rules(commit):
        if commit == "gone":
            raise ApiNotFoundError("not found")
        return make_rule_set(make_rule())

    processor.client.get_rules.side_effect = get_rules

    assert len(indicators(run(processor))) == 1


def test_enabling_attack_patterns_sends_the_rules_again():
    rule_sets = {"a": make_rule_set(make_rule())}
    processor = make_processor(rule_sets, "a", import_attack_patterns=False)
    run(processor)
    processor.settings = make_settings(import_attack_patterns=True)

    assert [i.stix_ids for i in indicators(run(processor))] == [
        [f"indicator--{FAMILY_ID}"]
    ]
