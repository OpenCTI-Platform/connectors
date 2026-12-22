from src.connector.models.configs.config_loader import ConfigLoaderConnector


def test_default_scope_covers_ipv4_and_ipv6(monkeypatch):
    monkeypatch.delenv("SCOPE", raising=False)
    monkeypatch.delenv("CONNECTOR_SCOPE", raising=False)

    config = ConfigLoaderConnector()

    assert config.scope == ["IPv4-Addr", "IPv6-Addr"]


def test_scope_can_be_overridden():
    config = ConfigLoaderConnector(scope="IPv4-Addr")

    assert config.scope == ["IPv4-Addr"]
