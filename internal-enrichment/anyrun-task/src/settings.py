"""OpenCTI ANY.RUN Sandbox connector settings module."""

import warnings
from typing import Any, Literal

from connectors_sdk import (
    BaseConfigModel,
    BaseConnectorSettings,
    BaseInternalEnrichmentConnectorConfig,
    ListFromString,
)
from connectors_sdk.models.enums import TLPLevel
from pydantic import (
    Field,
    SecretStr,
    model_validator,
)

# Maps each field of the `AnyRunTaskConfig` model to the places where the old
# config.yml had its value: {"<old section>": "<old key>"}
#
# The old config.yml spread the options over several sections: `anyrun_opt`,
# `anyrun_obj`, `anyrun_env` and one section per operating system. See the sample of
# the latest release (7.261127.0):
# https://github.com/OpenCTI-Platform/connectors/blob/7.261127.0/internal-enrichment/anyrun-task/src/config.yml.sample
# Now all the options are fields of the `AnyRunTaskConfig` model, named after their
# environment variable.
_LEGACY_YML_PATHS = {
    "opt_timeout": {"anyrun_opt": "opt_timeout"},
    "opt_network_connect": {"anyrun_opt": "opt_network_connect"},
    "opt_network_fakenet": {"anyrun_opt": "opt_network_fakenet"},
    "tor": {"anyrun_opt": "opt_network_tor"},
    "geo": {"anyrun_opt": "opt_network_geo"},
    "mitm": {"anyrun_opt": "opt_network_mitm"},
    "residential_proxy": {"anyrun_opt": "opt_network_residential_proxy"},
    "residential_proxy_geo": {"anyrun_opt": "opt_network_residential_proxy_geo"},
    "privacy_type": {"anyrun_opt": "opt_privacy_type"},
    "obj_ext_extension": {"anyrun_obj": "obj_ext_extension"},
    "os_type": {"anyrun_env": "os_type"},
    "env_locale": {"anyrun_env": "env_locale"},
    "obj_ext_browser": {"anyrun_env": "obj_ext_browser"},
    "env_version": {"anyrun_windows_env": "env_version"},
    "env_bitness": {"anyrun_windows_env": "env_bitness"},
    "env_type": {"anyrun_windows_env": "env_type"},
    "obj_force_elevation": {"anyrun_windows_env": "obj_force_elevation"},
    "run_as_root": {"anyrun_linux_env": "run_as_root"},
    "obj_ext_startfolder": {
        "anyrun_windows_env": "obj_ext_startfolder",
        "anyrun_linux_env": "obj_ext_startfolder",
    },
    "obj_ext_cmd": {
        "anyrun_windows_env": "obj_ext_cmd",
        "anyrun_linux_env": "obj_ext_cmd",
        "anyrun_android_env": "obj_ext_cmd",
    },
}
# All the old sections. They are removed from the config and replaced by `anyrun`.
_LEGACY_YML_SECTIONS = (
    "anyrun_opt",
    "anyrun_obj",
    "anyrun_env",
    "anyrun_windows_env",
    "anyrun_linux_env",
    "anyrun_android_env",
)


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
    privacy_type: Literal["public", "bylink", "owner", "byteam"] = Field(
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
    env_version: Literal["7", "10", "11", "server 2025"] = Field(
        description="Windows only. Version of OS.",
        default="10",
    )
    env_bitness: Literal["32", "64"] = Field(
        description="Windows only. Bitness of Operation System. Supports 32, 64.",
        default="64",
    )
    env_type: Literal["complete", "development"] = Field(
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
    obj_ext_startfolder: Literal[
        "desktop", "home", "downloads", "appdata", "temp", "windows", "root"
    ] = Field(
        description=(
            "Windows and Linux only. Start object from. "
            "Windows supports: desktop, home, downloads, appdata, temp, windows, root. "
            "Linux supports: desktop, home, downloads, temp."
        ),
        default="temp",
    )
    obj_ext_browser: Literal[
        "Google Chrome", "Mozilla Firefox", "Internet Explorer", "Microsoft Edge"
    ] = Field(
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
            return {key: value for key, value in data.items() if value != ""}
        return data


class ConnectorSettings(BaseConnectorSettings):
    """Settings of the ANY.RUN Sandbox connector."""

    connector: AnyRunTaskConnectorConfig = Field(
        default_factory=AnyRunTaskConnectorConfig
    )
    anyrun: AnyRunTaskConfig = Field(default_factory=AnyRunTaskConfig)

    @model_validator(mode="before")
    @classmethod
    def _flatten_legacy_config_sections(cls, data: dict[str, Any]) -> dict[str, Any]:
        """Flatten the old `anyrun_*` sections of config.yml into the `anyrun` section.

        The environment variables never used these sections, so only config.yml is
        concerned. A value already set in the `anyrun` section wins.
        """
        data = dict(data)
        anyrun = dict(data.get("anyrun") or {})
        legacy = {
            name: (data.pop(name) or {})
            for name in _LEGACY_YML_SECTIONS
            if name in data
        }

        for name in legacy:
            warnings.warn(
                f"Deprecated section '{name}' found. Use the 'anyrun' section instead.",
                stacklevel=2,
            )

        # Windows is the default `os_type`.
        os_type = (
            anyrun.get("os_type")  # new path: `anyrun.os_type`
            or legacy.get("anyrun_env", {}).get("os_type")  # old path
            or "windows"
        )

        # Only the section of the configured operating system was read.
        read = {"anyrun_opt", "anyrun_obj", "anyrun_env", f"anyrun_{os_type}_env"}

        for field, paths in _LEGACY_YML_PATHS.items():
            for section, key in paths.items():
                if section in read and key in legacy.get(section, {}):
                    anyrun.setdefault(field, legacy[section][key])

        if anyrun:
            data["anyrun"] = anyrun
        return data
