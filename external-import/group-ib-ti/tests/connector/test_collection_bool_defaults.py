"""Per-collection on/off options publish their real default (#8152).

A ``None`` default showed an unchecked box in the manager UI that the adapters
read as "on" (``get_setting_bool(..., default=True)``), so these options could
not be turned off.
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest
from connector.settings import (
    _COLLECTION_EXTRA_KEYS,
    COLLECTION_BOOL_DEFAULTS,
    CollectionSettings,
    ConfigConnector,
    TIApiConfig,
)

ADAPTERS_DIR = Path(__file__).resolve().parents[2] / "src" / "adapters"

# Upstream API filters, only forwarded to Group-IB when set.
UPSTREAM_FILTERS = {
    "use_hunting_rules",
    "unique",
    "combolist",
    "probable_corporate_access",
}

# Keys read through ``_should_include_label_type`` (built at runtime, default True).
LABEL_TYPE_KEYS = {
    "include_threat_actor_labels",
    "include_malware_labels",
    "include_source_type_labels",
    "include_nation_state_label",
    "include_cybercriminal_label",
    "include_context_label",
}


def _declared_collection_keys():
    for env_slug, extra_keys in _COLLECTION_EXTRA_KEYS.items():
        for key in extra_keys.split():
            yield env_slug, key


def _adapter_call_site_defaults() -> dict[str, set[bool]]:
    """Literal ``get_setting_bool(collection, "key", default=...)`` calls."""
    defaults: dict[str, set[bool]] = {}
    for path in ADAPTERS_DIR.rglob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if not (
                isinstance(node, ast.Call)
                and getattr(node.func, "attr", "") == "get_setting_bool"
            ):
                continue
            args = list(node.args) + [k.value for k in node.keywords]
            key, default = args[1], args[2]
            if isinstance(key, ast.Constant):
                defaults.setdefault(key.value, set()).add(default.value)
    return defaults


def test_every_bool_option_has_a_declared_default():
    bool_options = {
        name
        for name, info in CollectionSettings.model_fields.items()
        if info.annotation in (bool, bool | None) and name != "enable"
    }

    assert bool_options - UPSTREAM_FILTERS == set(COLLECTION_BOOL_DEFAULTS)


def test_declared_defaults_match_the_adapters():
    call_sites = _adapter_call_site_defaults()

    for key, defaults in call_sites.items():
        assert defaults == {COLLECTION_BOOL_DEFAULTS[key]}, key
    for key in LABEL_TYPE_KEYS:
        assert COLLECTION_BOOL_DEFAULTS[key] is True, key


@pytest.mark.parametrize("env_slug,key", list(_declared_collection_keys()))
def test_schema_publishes_the_runtime_default(env_slug, key):
    field = TIApiConfig.model_fields[f"collections_{env_slug}_{key}"]

    if key in UPSTREAM_FILTERS:
        assert field.default is None
    elif key in COLLECTION_BOOL_DEFAULTS:
        assert field.default is COLLECTION_BOOL_DEFAULTS[key]


def test_label_option_is_on_when_unset():
    config = ConfigConnector()

    assert config.get_setting_bool("apt/threat", "include_nation_state_label") is True


def test_label_option_can_be_turned_off(monkeypatch):
    monkeypatch.setenv(
        "TI_API_COLLECTIONS_APT_THREAT_INCLUDE_NATION_STATE_LABEL", "false"
    )
    config = ConfigConnector()

    assert config.get_setting_bool("apt/threat", "include_nation_state_label") is False


def test_upstream_filter_stays_unset(monkeypatch):
    config = ConfigConnector()

    assert config.get_collection_settings("compromised_account_group", "unique") is None


def test_global_setting_still_applies_when_collection_is_unset(monkeypatch):
    """An unset collection option falls back to the global extra setting."""
    monkeypatch.setenv("TI_API_EXTRA_SETTINGS_INCLUDE_NATION_STATE_LABEL", "false")
    config = ConfigConnector()

    assert config.get_setting_bool("apt/threat", "include_nation_state_label") is False


def test_explicit_collection_setting_wins_over_global(monkeypatch):
    monkeypatch.setenv("TI_API_EXTRA_SETTINGS_INCLUDE_NATION_STATE_LABEL", "false")
    monkeypatch.setenv(
        "TI_API_COLLECTIONS_APT_THREAT_INCLUDE_NATION_STATE_LABEL", "true"
    )
    config = ConfigConnector()

    assert config.get_setting_bool("apt/threat", "include_nation_state_label") is True


def test_unset_collection_option_reads_as_unset():
    """Direct readers (``get_collection_settings``) keep seeing ``None``."""
    config = ConfigConnector()

    assert config.get_collection_settings("osi_public_leak", "full_data") is None
