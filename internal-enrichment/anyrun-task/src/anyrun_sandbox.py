import time

from anyrun.connectors import SandboxConnector
from anyrun.connectors.sandbox.base_connector import BaseSandboxConnector
from anyrun.connectors.sandbox.operation_systems import (
    AndroidConnector,
    LinuxConnector,
    WindowsConnector,
)
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings

# Mapping from the name of an ANY.RUN SDK parameter to the name of the matching
# setting in the `anyrun` section.
_BASE_PARAMS: dict[str, str] = {
    "env_locale": "env_locale",
    "opt_network_connect": "opt_network_connect",
    "opt_network_fakenet": "opt_network_fakenet",
    "opt_network_tor": "tor",
    "opt_network_geo": "geo",
    "opt_network_mitm": "mitm",
    "opt_network_residential_proxy": "residential_proxy",
    "opt_network_residential_proxy_geo": "residential_proxy_geo",
    "opt_privacy_type": "privacy_type",
    "obj_ext_extension": "obj_ext_extension",
    "opt_timeout": "opt_timeout",
}


class AnyRunSandbox:
    VERSION = "OpenCTI:7.260401.0"

    def __init__(
        self, helper: OpenCTIConnectorHelper, settings: ConnectorSettings
    ) -> None:
        self._params: dict[str, bool | int | None | str | bytes] | None = None
        self._helper = helper
        self._settings = settings
        self._analysis_type: str | None = None

    @property
    def _api_key(self) -> str:
        return self._settings.anyrun.api_key.get_secret_value()

    def load_analysis_object(self, opencti_entity: dict) -> None:
        """
        Setups ANY.RUN client using OpenCTI entity data

        :param opencti_entity: OpenCTI entity
        """
        if opencti_entity["entity_type"] == "StixFile":
            if not opencti_entity["importFiles"]:
                raise ValueError(
                    "Failed to stat analysis. Observable hasn't attachments"
                )

            self._params = self._build_params(
                self._get_file_content(opencti_entity["importFiles"][-1]), "File"
            )
            self._analysis_type = "File"
        elif opencti_entity["entity_type"] == "Url":
            self._params = self._build_params(opencti_entity["value"], "Url")
            self._analysis_type = "Url"
        else:
            raise ValueError("Wrong scope! Supported only StixFile and Url observables")

    def process_analysis(self) -> dict:
        """
        Starts new ANY.RUN Sandbox analysis using os_type option value

        """
        os_type = self._settings.anyrun.os_type
        if os_type == "windows":
            return self._process_windows_analysis()
        elif os_type == "linux":
            return self._process_linux_analysis()
        return self._process_android_analysis()

    def get_iocs(self, task_uuid) -> list[dict] | None:
        """
        Loads ANY.RUN task indicators

        :param task_uuid: ANY.RUN task uuid
        :return: List of indicators if exists
        """
        with SandboxConnector.windows(
            self._api_key,
            integration=self.VERSION,
            enable_requests=True,
        ) as connector:
            iocs = connector.get_analysis_report(
                task_uuid, report_format="ioc", ioc_reputation="all"
            )

        return iocs if iocs else None

    def get_report(self, task_uuid: str) -> bytes | dict:
        """
        Loads ANY.RUN task html report

        :param task_uuid: ANY.RUN task uuid
        :return: HTML report bytes
        """
        with BaseSandboxConnector(
            self._api_key,
            integration=self.VERSION,
            enable_requests=True,
        ) as connector:
            return connector.get_analysis_report(task_uuid, "html")

    def get_verdict(self, task_uuid: str) -> str:
        """
        Loads ANY.RUN task verdict

        :param task_uuid: ANY.RUN task uuid
        :return: Verdict
        """
        with BaseSandboxConnector(
            self._api_key,
            integration=self.VERSION,
            enable_requests=True,
        ) as connector:
            return connector.get_analysis_verdict(task_uuid)

    def _build_params(
        self, submission_obj: str | tuple[bytes, str], entity_type: str
    ) -> dict[str, bool | int | None | str | bytes]:
        """
        Builds the parameters of the ANY.RUN analysis from the connector settings

        :param submission_obj: Url value, or file content and file name
        :param entity_type: "File" or "Url"
        :return: Keyword arguments for the ANY.RUN SDK
        """
        anyrun = self._settings.anyrun
        os_type = anyrun.os_type

        params: dict[str, bool | int | None | str | bytes] = {
            name: getattr(anyrun, setting) for name, setting in _BASE_PARAMS.items()
        }

        if os_type == "windows":
            params["env_version"] = anyrun.env_version
            # The ANY.RUN SDK expects a number.
            params["env_bitness"] = int(anyrun.env_bitness)
            params["env_type"] = anyrun.env_type

        if entity_type == "File":
            params["file_content"], params["filename"] = submission_obj
            # An empty command is the same as no command.
            params["obj_ext_cmd"] = anyrun.obj_ext_cmd or None
            if os_type in ("windows", "linux"):
                params["obj_ext_startfolder"] = anyrun.obj_ext_startfolder
            if os_type == "windows":
                params["obj_force_elevation"] = anyrun.obj_force_elevation
            if os_type == "linux":
                params["run_as_root"] = anyrun.run_as_root
        else:
            params["obj_url"] = submission_obj
            params["obj_ext_browser"] = anyrun.obj_ext_browser

        return params

    def _get_file_content(self, file: dict) -> tuple[bytes, str]:
        """
        Loads OpenCTI entity file

        :param file: OpenCTI file params
        :return: File data
        """
        artifact_url = (
            f'{self._helper.opencti_url.rstrip("/")}/storage/get/{file.get("id")}'
        )
        try:
            return self._helper.api.fetch_opencti_file(
                artifact_url, binary=True
            ), file.get("name")
        except Exception as err:
            raise ValueError("Error fetching attachment from the observable") from err

    def _process_windows_analysis(self) -> dict:
        """
        Initializes ANY.RUN Sandbox analysis using Windows environment

        :return: ANY.RUN Sandbox analysis summary
        """
        with SandboxConnector.windows(
            self._api_key,
            integration=self.VERSION,
            enable_requests=True,
        ) as connector:
            summary = self._get_submission(connector)
            return summary

    def _process_linux_analysis(self) -> dict:
        """
        Initializes ANY.RUN Linux analysis using Windows environment

        :return: ANY.RUN Linux analysis summary
        """
        with SandboxConnector.linux(
            self._api_key,
            integration=self.VERSION,
            enable_requests=True,
        ) as connector:
            summary = self._get_submission(connector)
            return summary

    def _process_android_analysis(self) -> dict:
        """
        Initializes ANY.RUN Android analysis using Windows environment

        :return: ANY.RUN Android analysis summary
        """
        with SandboxConnector.android(
            self._api_key,
            integration=self.VERSION,
            enable_requests=True,
        ) as connector:
            summary = self._get_submission(connector)
            return summary

    def _get_submission(
        self, connector: WindowsConnector | LinuxConnector | AndroidConnector
    ) -> dict:
        """
        Process analysis

        :param connector: ANY.RUN Sandbox connector instance
        :return: ANY.RUN analysis summary
        """
        connector.check_authorization()

        if self._analysis_type == "File":
            task_uuid = connector.run_file_analysis(**self._params)
        else:
            task_uuid = connector.run_url_analysis(**self._params)

        time.sleep(10)

        self._helper.log_info("Analysis is started successfully.")
        for status in connector.get_task_status(task_uuid):
            self._helper.log_info(str(status))

        self._helper.log_info("Analysis is completed. Processing the report results.")
        return connector.get_analysis_report(task_uuid, report_format="json")
