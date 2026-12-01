"""OpenCTI ANY.RUN Sandbox connector settings module."""

import warnings
from typing import Any, Literal, Self

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import Field, ModelWrapValidatorHandler, SecretStr, model_validator

# Old config.yml sections that hold the analysis options. They were read one by
# one with `get_config_variable`. All of them now live in the `anyrun` section.
_LEGACY_COMMON_SECTIONS = ("anyrun_opt", "anyrun_obj", "anyrun_env")

# Old config.yml sections of the operating systems. Only the one that matches
# `os_type` was read, because they share some key names.
_LEGACY_OS_SECTIONS = {
    "windows": "anyrun_windows_env",
    "linux": "anyrun_linux_env",
    "android": "anyrun_android_env",
}

# Old config.yml keys that differ from the environment variable name.
# The environment variable name is the name of the new setting.
_LEGACY_KEY_RENAMES = {
    "opt_network_tor": "tor",
    "opt_network_geo": "geo",
    "opt_network_mitm": "mitm",
    "opt_network_residential_proxy": "residential_proxy",
    "opt_network_residential_proxy_geo": "residential_proxy_geo",
    "opt_privacy_type": "privacy_type",
}


class AnyRunTaskConnectorConfig(BaseInternalEnrichmentConnectorConfig):
    """Defaults of the `connector` section for the ANY.RUN Sandbox connector."""

    id: str = Field(
        description="A UUID v4 to identify the connector in OpenCTI.",
        default="5e224cc3-a772-49d9-b16d-dd6cd56bf4bd",
    )
    name: str = Field(
        description="The name of the connector.",
        default="ANY.RUN task",
    )
    scope: ListFromString = Field(
        description="The scope of the connector.",
        default=["StixFile", "Url"],
    )
    # The connector does not check the TLP yet: None means no limit.
    max_tlp: TLPLevel | None = Field(
        description=(
            "The highest TLP of the entities the connector is allowed to enrich. "
            "Not checked yet: the connector enriches entities of any TLP."
        ),
        default=None,
    )


class AnyRunTaskConfig(BaseConfigModel):
    """Settings specific to the ANY.RUN Sandbox connector.

    Only `opt_timeout` has no default, because ANY.RUN uses a different one for
    each analysis type.
    """

    api_key: SecretStr = Field(
        description="ANY.RUN Sandbox API-KEY. See 'Generate API-KEY' section in the README file.",
    )
    enable_ioc: bool = Field(
        description="Add found indicators to the OpenCTI Indicators and Observables tab.",
        default=True,
    )

    # Analysis options.
    opt_timeout: int | None = Field(
        description="Select analysis completion time. Size range: 10-660 seconds.",
        default=None,
    )
    opt_network_connect: bool = Field(
        description="Enable network connection.",
        default=True,
    )
    opt_network_fakenet: bool = Field(
        description="Enable FakeNet feature.",
        default=False,
    )
    tor: bool = Field(
        description="Enable TOR using.",
        default=False,
    )
    geo: str = Field(
        description="TOR geolocation option. Example: US, AU.",
        default="fastest",
    )
    mitm: bool = Field(
        description="Enable HTTPS MITM Proxy using.",
        default=False,
    )
    residential_proxy: bool = Field(
        description="Residential proxy using.",
        default=False,
    )
    residential_proxy_geo: str = Field(
        description="Residential proxy geolocation option. Example: US, AU.",
        default="fastest",
    )
    privacy_type: str = Field(
        description="Privacy settings. Supports: public, bylink, owner, byteam.",
        default="bylink",
    )

    # Analysis object options.
    obj_ext_extension: bool = Field(
        description="Automatically change file extension to valid.",
        default=True,
    )

    # Analysis environment options.
    env_locale: str = Field(
        description=(
            "Operation system's language. Use locale identifier or country name "
            "(Ex: 'en-US' or 'Brazil'). Case-insensitive."
        ),
        default="en-US",
    )
    os_type: Literal["windows", "linux", "android"] = Field(
        description=(
            "Operating system of the analysis environment. "
            "Supports: windows, linux, android."
        ),
        default="windows",
    )

    # Windows environment options.
    env_version: str = Field(
        description="Windows only. Version of OS. Supports: 7, 10, 11.",
        default="10",
    )
    env_bitness: int = Field(
        description="Windows only. Bitness of Operation System. Supports 32, 64.",
        default=64,
    )
    env_type: str = Field(
        description=(
            "Windows only. Environment preset type. You can select development env for "
            "OS Windows 10 x64. For all other cases, complete env is required."
        ),
        default="complete",
    )
    obj_force_elevation: bool = Field(
        description=(
            "Windows only. Forces the file to execute with elevated privileges and an "
            "elevated token (for PE32, PE32+, PE64 files only)."
        ),
        default=True,
    )

    # Windows and Linux environment options.
    obj_ext_startfolder: str = Field(
        description=(
            "Windows and Linux only. Start object from. "
            "Windows supports: desktop, home, downloads, appdata, temp, windows, root. "
            "Linux supports: desktop, home, downloads, temp."
        ),
        default="temp",
    )
    obj_ext_browser: str = Field(
        description=(
            "Windows and Linux only, for the Url analysis. Browser name. "
            "Windows supports: Google Chrome, Mozilla Firefox, Internet Explorer, Microsoft Edge. "
            "Linux supports: Google Chrome, Mozilla Firefox."
        ),
        default="Google Chrome",
    )

    # Linux environment options.
    run_as_root: bool = Field(
        description="Linux only. Run file with superuser privileges.",
        default=True,
    )

    # Windows, Linux and Android environment options.
    obj_ext_cmd: str = Field(
        description=(
            "Windows, Linux and Android only. Optional command-line arguments for the "
            "analyzed object. Leave it empty to apply the default behavior."
        ),
        default="",
    )

    @model_validator(mode="before")
    @classmethod
    def _ignore_empty_values(cls, data: Any) -> Any:
        """Treat an empty value as not set, like the previous config loader did."""
        if isinstance(data, dict):
            return {
                key: value
                for key, value in data.items()
                if key == "api_key" or value != ""
            }
        return data


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the ANY.RUN Sandbox connector."""

    connector: AnyRunTaskConnectorConfig = Field(
        default_factory=AnyRunTaskConnectorConfig
    )
    anyrun: AnyRunTaskConfig = Field(default_factory=AnyRunTaskConfig)

    @model_validator(mode="wrap")
    @classmethod
    def _load_config_dict(
        cls, data: Any, handler: ModelWrapValidatorHandler[Self]
    ) -> Self:
        """Load the config as the SDK does, then migrate the old config.yml sections.

        The migration is done here because the validators of this class run before
        the SDK one that loads the config, so they would only see an empty dict.
        """
        return super()._load_config_dict(  # type: ignore[no-any-return]
            data,
            lambda config_dict: handler(
                cls._migrate_legacy_config_sections(config_dict)
            ),
        )

    @staticmethod
    def _migrate_legacy_config_sections(data: dict[str, Any]) -> dict[str, Any]:
        """Move the old `anyrun_*` sections of config.yml to the `anyrun` section.

        The environment variables never used these sections, so only config.yml is
        concerned. A value already set in the `anyrun` section wins.
        """
        data = dict(data)
        anyrun = dict(data.get("anyrun") or {})
        legacy_sections = {
            name: data.pop(name)
            for name in (*_LEGACY_COMMON_SECTIONS, *_LEGACY_OS_SECTIONS.values())
            if name in data
        }

        # Windows is the default `os_type`.
        os_type = (
            anyrun.get("os_type")
            or (legacy_sections.get("anyrun_env") or {}).get("os_type")
            or "windows"
        )
        used_sections = (
            *_LEGACY_COMMON_SECTIONS,
            *([_LEGACY_OS_SECTIONS[os_type]] if os_type in _LEGACY_OS_SECTIONS else []),
        )

        for name, section in legacy_sections.items():
            warnings.warn(
                f"Deprecated section '{name}' found. Use the 'anyrun' section instead.",
                stacklevel=2,
            )
            if name not in used_sections:
                continue
            for key, value in (section or {}).items():
                anyrun.setdefault(_LEGACY_KEY_RENAMES.get(key, key), value)

        if anyrun:
            data["anyrun"] = anyrun
        return data
