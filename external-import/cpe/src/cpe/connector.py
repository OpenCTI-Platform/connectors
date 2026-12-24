import math
import sys
import time
from datetime import datetime, timezone

import langcodes
import requests
import stix2
from pycti import OpenCTIConnectorHelper
from requests.adapters import HTTPAdapter
from urllib3.util import Retry

from .settings import ConnectorSettings

APP_VERSION = "1.0.0"


class NistApiError(Exception):
    """Raised when the NIST API answers with anything other than a success."""


class CPEConnector:
    def __init__(self, config: ConnectorSettings, helper: OpenCTIConnectorHelper):
        """
        Initializes the CPE connector
        """
        self.config = config
        self.helper = helper
        self.base_url = self.config.cpe.base_url
        self.api_key = self.config.cpe.api_key.get_secret_value()

    def _get(self, api_url, context: str) -> dict:
        """
        Performs a GET request against the NIST API and returns the decoded payload.

        Args:
            api_url (str): The URL to call
            context (str): What is being retrieved, used in the error message

        Returns:
            dict: The decoded JSON payload

        Raises:
            NistApiError: If the API does not answer with a 200
        """
        session = requests.Session()
        headers = {
            "apiKey": self.api_key,
            "User-Agent": f"OpenCTI-cpe-connector/{APP_VERSION}",
        }
        retry_strategy = Retry(
            total=4, backoff_factor=6, status_forcelist=[429, 500, 502, 503, 504]
        )
        adapter = HTTPAdapter(max_retries=retry_strategy)
        session.mount("https://", adapter)
        response = session.get(str(api_url), headers=headers)
        if response.status_code != 200:
            # On client errors the NIST API answers with an empty body and puts the
            # reason in a response header named "message" (e.g. "Invalid apiKey.").
            # See https://nvd.nist.gov/developers/start-here
            raise NistApiError(
                f"Error retrieving {context} from the NIST API: "
                f"{response.status_code} - {response.headers.get('message', 'no message header')}"
            )
        return response.json()

    def _get_request_params(self, api_url) -> dict:
        """
        Collects the request parameters from the NIST API

        Args:
            api_url (str): The URL to use to collect the request parameters

        Returns:
            dict: The request parameters

        Raises:
            NistApiError: If the API does not answer with a 200
        """
        self.helper.log_debug("Retrieving the API request parameters...")
        payload = self._get(api_url, "the API request parameters")
        parameters = dict(
            resultsPerPage=payload.get("resultsPerPage"),
            startIndex=payload.get("startIndex"),
            totalResults=payload.get("totalResults"),
        )
        self.helper.log_debug("API request parameters retrieved!")
        return parameters

    def _get_cpe_list(self, api_url) -> list:
        """
        Collects the CPE list from the NIST API

        Args:
            api_url (str): The URL to use to collect the CPE list

        Returns:
            list: The CPE list

        Raises:
            NistApiError: If the API does not answer with a 200
        """
        self.helper.log_debug(api_url)
        payload = self._get(api_url, "the CPE list")
        self.helper.log_info(str(payload.get("resultsPerPage")) + " CPEs retrieved!")
        return payload

    def _get_date_iso(self, timestamp: int) -> str:
        """
        Converts a timestamp to a UTC date in ISO 8601 format

        The "Z" suffix is used instead of "+00:00": the date is put unencoded in the
        query string, where a "+" is decoded as a space and rejected by the NIST API.

        Args:
            timestamp (int): The timestamp to convert

        Returns:
            str: The date formatted as "YYYY-MM-DDTHH:MM:SSZ"
        """
        return datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
            "%Y-%m-%dT%H:%M:%SZ"
        )

    def _get_api_url(self, start_index, start_date, end_date) -> str:
        """
        Returns the API URL to use for the connector

        Args:
            startIndex (int): The index to start from
            start_date (str): The start date to use
            end_date (str): The end date to use

        Returns:
            str: The API URL to use
        """
        if start_date is None and end_date is None:
            return f"{self.base_url}?startIndex={start_index}"
        else:
            return f"{self.base_url}?startIndex={start_index}&lastModStartDate={start_date}&lastModEndDate={end_date}"

    @staticmethod
    def _split_cpe(cpe: str) -> list[str]:
        """
        Splits a CPE 2.3 formatted string on its unescaped ":" separators

        A colon inside a field is escaped as "\\:" and must not split the field.
        The escapes are kept in the returned fields, see `_unescape_cpe_field`.

        Args:
            cpe (str): The CPE 2.3 formatted string

        Returns:
            list[str]: The raw fields of the CPE
        """
        fields = []
        current = []
        escaped = False
        for char in cpe:
            if escaped:
                current.append(char)
                escaped = False
            elif char == "\\":
                current.append(char)
                escaped = True
            elif char == ":":
                fields.append("".join(current))
                current = []
            else:
                current.append(char)
        fields.append("".join(current))
        return fields

    @staticmethod
    def _unescape_cpe_field(field: str) -> str:
        """
        Removes the backslash escapes of a CPE 2.3 field

        Args:
            field (str): A raw CPE field

        Returns:
            str: The field without escapes, e.g. "a\\:b" becomes "a:b"
        """
        result = []
        escaped = False
        for char in field:
            if escaped:
                result.append(char)
                escaped = False
            elif char == "\\":
                escaped = True
            else:
                result.append(char)
        return "".join(result)

    def _get_cpe_infos(self, cpe: str) -> dict:
        """
        Returns the vendor, name, version and language of a CPE

        Args:
            cpe (str): The CPE to get the informations from

        Returns:
            dict: A dictionary containing the vendor, name, version and language of the CPE
        """
        fields = self._split_cpe(cpe)
        is_hardware = fields[2] == "h"
        if fields[3] == "*":
            vendor = ""
        else:
            vendor = self._unescape_cpe_field(fields[3])
        if fields[4] == "*":
            name = ""
        else:
            name = self._unescape_cpe_field(fields[4]).replace("_", " ")
        if fields[5] == "*":
            version = ""
        else:
            version = self._unescape_cpe_field(fields[5])
        if fields[8] == "*":
            language = ""
        else:
            try:
                language = langcodes.standardize_tag(
                    self._unescape_cpe_field(fields[8]), "ietf"
                )
            except Exception as e:
                language = ""
                self.helper.log_error(f"Error while getting language. {str(e)}")
        return {
            "is_hardware": is_hardware,
            "vendor": vendor,
            "name": name,
            "version": version,
            "language": language,
        }

    def _json_to_stix(self, json_objects: dict) -> list:
        """
        Converts a JSON object to a STIX2 object

        Args:
            self
            json_objects (dict): A NVD CPE API page, whose `products` are converted

        Returns:
            list: A list of STIX2 objects
        """
        self.helper.log_info("Converting JSON objects to STIX2 objects...")
        products = json_objects.get("products", [])
        results_per_page = json_objects.get("resultsPerPage")
        # NVD may announce more records than it returns (#8767): trust `products`.
        if results_per_page is not None and results_per_page != len(products):
            self.helper.connector_logger.warning(
                "NVD page holds a different number of products than resultsPerPage",
                {"results_per_page": results_per_page, "products": len(products)},
            )
        stix_objects = []
        for product in products:
            cpename = product["cpe"]["cpeName"]
            cpe_infos = self._get_cpe_infos(cpename)
            if (
                product["cpe"]["deprecated"] is False
                and cpe_infos["is_hardware"] is False
            ):
                self.helper.log_debug(f"Creating a software for the CPE: {cpename}")
                software = stix2.Software(
                    type="software",
                    spec_version="2.1",
                    name=self._get_cpe_title(product["cpe"]),
                    cpe=cpename,
                    languages=cpe_infos["language"],
                    vendor=cpe_infos["vendor"],
                    version=cpe_infos["version"],
                )
                stix_objects.append(software)
        self.helper.log_info(f"{len(stix_objects)} STIX2 objects have been created!")
        return stix_objects

    def _get_cpe_title(self, cpe: dict) -> str:
        """
        Extracts the title from the cpe.

        Args:
            self
            cpe (dict): The cpe where the title is extracted

        Returns:
            str: The title of the cpe.
        """
        cpe_title = ""
        for title in cpe["titles"]:
            if title["lang"] == "en":
                cpe_title = title["title"]
        if cpe_title == "":
            cpe_title = self._get_cpe_infos(cpe["cpeName"])["name"]
        return cpe_title

    def _import_all(self, work_id) -> None:
        """
        Imports all the CPEs from the NIST API

        Args:
            work_id (str): The work ID to use
        """
        self.helper.log_info(
            f"{self.helper.connect_name} connector is starting the collection of all CPEs..."
        )
        api_url = self._get_api_url(0, None, None)
        parameters = self._get_request_params(api_url)
        if parameters["totalResults"] == 0:
            self.helper.log_info("No CPEs to import!")
            return
        total_request = math.ceil(
            parameters["totalResults"] / parameters["resultsPerPage"]
        )
        stix_objects = []
        for i in range(total_request):
            api_url = self._get_api_url(i * parameters["resultsPerPage"], None, None)
            json_objects = self._get_cpe_list(api_url)
            stix_objects = self._json_to_stix(json_objects)
            bundle = stix2.Bundle(objects=stix_objects, allow_custom=True).serialize()
            self.helper.log_info(
                f"Sending {len(stix_objects)} STIX objects to OpenCTI..."
            )
            self.helper.send_stix2_bundle(bundle, update=False, work_id=work_id)
            time.sleep(6)

    def _import_date(self, work_id) -> None:
        """
        Imports the CPEs from the NIST API based on a time difference between the last run and the current time

        Args:
            work_id (str): The work ID to use
        """
        self.helper.log_info(
            f"{self.helper.connect_name} connector is starting the collection of CPEs based on a time difference..."
        )
        last_run_date = self._get_date_iso(self.last_run)
        current_date = self._get_date_iso(self.current_run)
        api_url = self._get_api_url(0, last_run_date, current_date)
        parameters = self._get_request_params(api_url)
        if parameters["totalResults"] == 0:
            self.helper.log_info("No CPEs to import!")
            return
        total_request = math.ceil(
            parameters["totalResults"] / parameters["resultsPerPage"]
        )
        stix_objects = []
        for i in range(total_request):
            api_url = self._get_api_url(
                i * parameters["resultsPerPage"], last_run_date, current_date
            )
            json_objects = self._get_cpe_list(api_url)
            stix_objects = self._json_to_stix(json_objects)
            bundle = stix2.Bundle(objects=stix_objects, allow_custom=True).serialize()
            self.helper.log_info(
                f"Sending {len(stix_objects)} STIX objects to OpenCTI..."
            )
            self.helper.send_stix2_bundle(bundle, update=False, work_id=work_id)
            time.sleep(6)

    def _execute_import(self, import_method, interval: float) -> None:
        """
        Runs an import, then reports the work and advances the state only on success.

        On failure the work is reported in error and `last_run` is left untouched, so
        the next run retries the same period instead of silently skipping it.

        Args:
            import_method (Callable[[str], None]): The import to run, taking a work ID
            interval (float): The connector interval in seconds, used for logging
        """
        now = datetime.fromtimestamp(self.current_run, tz=timezone.utc)
        friendly_name = f"{self.helper.connect_name} run @ " + now.strftime(
            "%Y-%m-%d %H:%M:%S"
        )
        work_id = self.helper.api.work.initiate_work(
            self.helper.connect_id, friendly_name
        )
        try:
            import_method(work_id)
        except Exception as err:
            message = f"{self.helper.connect_name} connector run failed: {err}"
            self.helper.log_error(message, {"error": str(err)})
            self.helper.api.work.to_processed(work_id, message, in_error=True)
            return

        message = (
            f"{self.helper.connect_name} connector successfully run, storing last_run as "
            + str(self.current_run)
        )
        self.helper.log_info(message)
        self.helper.log_debug(
            f"Grabbing current state and update it with last_run: {self.current_run}"
        )
        current_state = self.helper.get_state()
        if current_state:
            current_state["last_run"] = self.current_run
        else:
            current_state = {"last_run": self.current_run}
        self.helper.set_state(current_state)
        self.helper.api.work.to_processed(work_id, message)
        self.helper.log_info(
            "Last_run stored, next run in: "
            + str(round(interval / 60 / 60, 2))
            + " hours"
        )

    def run(self) -> None:
        """
        Runs the CPE connector
        """
        self.helper.log_info(f"Starting {self.helper.connect_name} connector...")
        interval = self.config.connector.duration_period.total_seconds()
        while True:
            try:
                self.current_run = int(time.time())
                current_state = self.helper.get_state()
                last_run = None
                if current_state is not None and "last_run" in current_state:
                    last_run = current_state["last_run"]
                    self.helper.log_info(
                        f"{self.helper.connect_name} connector last run: "
                        + datetime.fromtimestamp(last_run, tz=timezone.utc).strftime(
                            "%Y-%m-%d %H:%M:%S"
                        )
                    )
                self.last_run = last_run
                if (
                    last_run is None
                    or self.current_run - last_run >= 120 * 24 * 60 * 60
                ):
                    if last_run is None:
                        self.helper.log_info(
                            f"{self.helper.connect_name} connector has never run"
                        )
                    else:
                        self.helper.log_info(
                            f"{self.helper.connect_name} connector has not run in more than 120 days"
                        )
                    self.helper.log_info(
                        f"{self.helper.connect_name} will run and collect all the CPEs!"
                    )
                    self._execute_import(self._import_all, interval)
                elif self.current_run - last_run >= interval:
                    self.helper.log_info(
                        f"{self.helper.connect_name} will run and collect the CPEs based on a time difference!"
                    )
                    self._execute_import(self._import_date, interval)
                else:
                    new_interval = interval - (self.current_run - last_run)
                    self.helper.log_info(
                        f"{self.helper.connect_name} connector will not run, next run in: "
                        + str(round(new_interval / 60 / 60, 2))
                        + " hours"
                    )
            except (KeyboardInterrupt, SystemExit):
                self.helper.log_info(f"{self.helper.connect_name} connector stopped")
                sys.exit(0)
            except Exception as e:
                self.helper.log_error(str(e))
            if self.helper.connect_run_and_terminate:
                self.helper.log_info(f"{self.helper.connect_name} connector ended")
                sys.exit(0)
            time.sleep(60)
