import pytest
import requests
from connector.dedupe import SentObjects
from connector.profiles import Profiles
from connectors_sdk import ApiClientError
from connectors_sdk.client.exceptions import ApiNotFoundError, ApiUnauthorizedError
from connectors_sdk.models import Country, Malware, Relationship, ThreatActorGroup
from connectors_sdk.models.enums import RelationshipType
from cyble_client import CybleProfileClient, profile_key


class _Logger:
    def __init__(self):
        self.warnings = []
        self.errors = []

    def warning(self, message, meta=None):
        self.warnings.append(message)

    def error(self, message, meta=None):
        self.errors.append(meta)

    def debug(self, *args, **kwargs):
        return None


@pytest.mark.parametrize(
    "name, key",
    [
        ("Vinci Rat", "vincirat"),
        ("Plume Castle", "plumecastle"),
        ("UNC6395 ", "unc6395"),
        ("Storm-2562", "storm2562"),
    ],
)
def test_profile_key(name, key):
    assert profile_key(name) == key


def _client(result):
    client = CybleProfileClient(base_url="https://bifrost.cyble.ai/", api_token="t")
    calls = []

    def fake_get(path, params=None):
        calls.append((path, params))
        if isinstance(result, Exception):
            raise result
        return result

    client._get = fake_get
    return client, calls


def test_client_paths_and_parsing():
    client, calls = _client({"success": True, "data": {"name": "X"}})
    assert client.get_actor("x") == {"name": "X"}
    assert client.get_malware("y") == {"name": "X"}
    assert calls == [
        ("/ti/engine/v1/actors/x/info", {"ta": "x"}),
        ("/ti/engine/v1/malware/x/info", {"tm": "y"}),
    ]


@pytest.mark.parametrize(
    "result",
    [
        pytest.param({"success": True, "data": None}, id="unknown_name"),
        pytest.param(ApiNotFoundError("404"), id="not_found"),
    ],
)
def test_client_returns_none_without_profile(result):
    client, _ = _client(result)
    assert client.get_malware("nothing") is None


@pytest.mark.parametrize(
    "result",
    [
        pytest.param({"success": False}, id="success_false"),
        pytest.param("not json", id="not_a_dict"),
        pytest.param(requests.ConnectionError("reset"), id="network"),
    ],
)
def test_client_raises_on_errors(result):
    client, _ = _client(result)
    with pytest.raises(ApiClientError):
        client.get_actor("x")


class _FakeClient:
    def __init__(self, error=None):
        self.calls = []
        self.error = error

    def get_actor(self, key):
        self.calls.append(key)
        if self.error:
            raise self.error
        return {"name": key}

    get_malware = get_actor


def test_profiles_cache_per_key():
    client = _FakeClient()
    profiles = Profiles(client, _Logger())
    assert profiles.actor("Plume Castle") == {"name": "plumecastle"}
    assert profiles.actor("PLUME CASTLE") == {"name": "plumecastle"}
    assert profiles.malware("Plume Castle") == {"name": "plumecastle"}
    assert client.calls == ["plumecastle", "plumecastle"]
    assert profiles.lookups == 2


def test_failed_lookup_gives_none_and_is_not_retried_in_the_run():
    client = _FakeClient(error=ApiClientError("500"))
    logger = _Logger()
    profiles = Profiles(client, logger)
    assert profiles.malware("Vinci Rat") is None
    assert profiles.malware("Vinci Rat") is None
    assert client.calls == ["vincirat"]
    assert len(logger.warnings) == 1


def test_rejected_token_stops_lookups_for_the_run():
    client = _FakeClient(error=ApiUnauthorizedError("401"))
    logger = _Logger()
    profiles = Profiles(client, logger)
    assert profiles.actor("A") is None
    assert profiles.actor("B") is None
    assert client.calls == ["a"]
    # Reported once, as a standard authentication error.
    assert [e["code"] for e in logger.errors] == ["api.authentication"]


def test_no_client_means_no_lookups():
    assert Profiles(None, _Logger()).actor("A") is None


def test_dedupe_skips_repeats_and_keeps_endpoints():
    sent = SentObjects()
    actor = ThreatActorGroup(name="A", description="details")
    india = Country(name="India")
    link = Relationship(type=RelationshipType.TARGETS, source=actor, target=india)
    assert len(sent.select_new([actor, india, link])) == 3
    assert sent.select_new([actor, india, link]) == []

    malware = Malware(name="M", is_family=True)
    uses = Relationship(type=RelationshipType.USES, source=actor, target=malware)
    # The new link brings the actor it points to, although it was sent before.
    new = sent.select_new([uses, malware])
    assert {o.id for o in new} == {uses.id, malware.id, actor.id}


def test_dedupe_sends_a_detailed_version_after_a_name_only_one():
    sent = SentObjects()
    assert len(sent.select_new([Malware(name="M", is_family=True)])) == 1
    detailed = Malware(name="M", is_family=True, description="details")
    assert sent.select_new([detailed]) == [detailed]
    assert sent.select_new([Malware(name="M", is_family=True)]) == []


def test_dedupe_prefers_the_detailed_version_within_a_batch():
    sent = SentObjects()
    stub = Malware(name="M", is_family=True)
    detailed = Malware(name="M", is_family=True, description="details")
    assert sent.select_new([stub, detailed]) == [detailed]


def test_dedupe_sends_a_profiled_version_without_description():
    # Some Cyble profiles have aliases and types but an empty summary.
    sent = SentObjects()
    sent.select_new([Malware(name="M", is_family=True)])
    profiled = Malware(name="M", is_family=True, aliases=["Other name"])
    assert sent.select_new([profiled]) == [profiled]


def test_dedupe_sends_a_changed_version_of_the_same_detail():
    sent = SentObjects()
    first = Malware(name="M", is_family=True, description="old")
    assert sent.select_new([first]) == [first]
    changed = Malware(name="M", is_family=True, description="new")
    assert sent.select_new([changed]) == [changed]
    assert sent.select_new([changed]) == []


def test_dedupe_prefers_the_later_version_on_a_tie():
    sent = SentObjects()
    old = Malware(name="M", is_family=True, description="old")
    new = Malware(name="M", is_family=True, description="new")
    assert sent.select_new([old, new]) == [new]


def test_prefetch_resolves_every_threat_on_a_page():
    client = _FakeClient()
    page = Profiles(client, _Logger()).prefetch(
        [
            {
                "related_threat_actors": ["Plume Castle"],
                "related_malware": ["Vinci Rat"],
            },
            {"related_malware": [{"name": "Vinci Rat"}]},
        ]
    )
    assert page.actor("Plume Castle") == {"name": "plumecastle"}
    assert page.malware("Vinci Rat") == {"name": "vincirat"}
    assert page.malware("Unknown") is None
    assert client.calls == ["plumecastle", "vincirat"]
