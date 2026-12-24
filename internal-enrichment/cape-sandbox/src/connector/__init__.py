from connector.settings import ConnectorSettings

__all__ = [
    "CapeSandboxConnector",
    "ConnectorSettings",
]


def __getattr__(name: str):
    if name == "CapeSandboxConnector":
        from connector.connector import CapeSandboxConnector

        return CapeSandboxConnector
    raise AttributeError(f"module 'connector' has no attribute {name!r}")
