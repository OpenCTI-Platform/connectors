from connector.settings import ConnectorSettings

__all__ = [
    "AssemblyLineConnector",
    "ConnectorSettings",
]


def __getattr__(name: str):
    if name == "AssemblyLineConnector":
        from connector.connector import AssemblyLineConnector

        return AssemblyLineConnector
    raise AttributeError(f"module 'connector' has no attribute {name!r}")
