"""Client for Recorded Future API
############################## TERMS OF USE ####################################
# The following code is provided for demonstration purposes only, and should   #
# not be used without independent verification. Recorded Future makes no       #
# representations or warranties, express, implied, statutory, or otherwise,    #
# regarding this code, and provides it strictly "as-is".                       #
# Recorded Future shall not be liable for, and you assume all risk of          #
# using the foregoing.                                                         #
################################################################################
"""

import io
import json
import string
from datetime import datetime
from urllib import parse

import requests
import requests.exceptions
from requests.adapters import HTTPAdapter
from urllib3.util.retry import Retry

API_BASE = "https://api.recordedfuture.com"
CONNECT_BASE = API_BASE + "/v2"
DETECTION_SEARCH = API_BASE + "/detection-rule/search"
CONNECT_IP_SEARCH = CONNECT_BASE + "/ip/search"
CONNECT_DOMAIN_SEARCH = CONNECT_BASE + "/domain/search"
CONNECT_URL_SEARCH = CONNECT_BASE + "/url/search"
FUSION_FILE_BASE = CONNECT_BASE + "/fusion/files"
VULNERABILITY_RISKLIST = CONNECT_BASE + "/vulnerability/risklist"
THREAT_ACTOR_PATH = "/public/opencti/threat_actors.json"
INSIKT_SOURCE = "VKz42X"
THREAT_MAPS_PATH = API_BASE + "/threat/maps"
LINKS_PATH = API_BASE + "/links/search"
ENTITY_MATCH_PATH = API_BASE + "/entity-match/entity"

ANALYST_NOTES_ENDPOINT = API_BASE + "/analyst-note"
ANALYST_NOTES_SEARCH_ENDPOINT = API_BASE + "/analyst-note/search"
ANALYST_NOTES_ATTACHMENT_ENDPOINT = API_BASE + "/analyst-note/attachment"
ANALYST_NOTES_LOOKUP_ENDPOINT = API_BASE + "/analyst-note/lookup"

# (connect, read) in seconds; a stalled call must fail instead of freezing the run
REQUEST_TIMEOUT = (10, 60)
FUSION_TIMEOUT = (10, 600)  # fusion files are large


class RFSession(requests.Session):
    """Session with a default timeout and a retry with backoff on 429 and 5xx"""

    def __init__(self, headers):
        super().__init__()
        self.headers.update(headers)
        retry = Retry(
            total=3,
            backoff_factor=2,
            status_forcelist=(429, 500, 502, 503, 504),
            allowed_methods=None,  # every call is read-only, so POST is safe to replay
            raise_on_status=False,  # callers expect HTTPError from raise_for_status
            respect_retry_after_header=False,  # a long Retry-After would stall the thread
        )
        self.mount("https://", HTTPAdapter(max_retries=retry))

    def request(self, *args, **kwargs):
        kwargs.setdefault("timeout", REQUEST_TIMEOUT)
        return super().request(*args, **kwargs)


def is_permanent_error(err: requests.exceptions.RequestException) -> bool:
    """A client error other than a timeout or a rate limit will fail again on retry."""
    response = getattr(err, "response", None)
    status = response.status_code if response is not None else None
    return status is not None and 400 <= status < 500 and status not in (408, 429)


class RFClient:
    """class for talking to the RF API, specifically pulling analyst notes"""

    def __init__(self, token, helper, header="OpenCTI"):
        """Inits function"""
        self.token = token
        self.headers = {"X-RFToken": token, "User-Agent": header}
        self.session = RFSession(self.headers)
        self.helper = helper

    def get_analyst_notes(
        self,
        published_since: datetime,
        pull_signatures: bool = False,
        insikt_only: bool = True,
        topic: str = None,
    ):
        """
        Pulls Analyst Notes from API
        :param published_since: only notes published at or after this date
        :param pull_signatures:
        :param insikt_only:
        :param topic:
        :param limit:
        :return: a list of dicts of notes
        """
        note_params = {
            "published": f"[{published_since.strftime('%Y-%m-%dT%H:%M:%S.%fZ')},)",
        }
        if insikt_only:
            note_params["source"] = INSIKT_SOURCE
        if topic:
            note_params["topic"] = topic

        notes = []
        has_more = True
        while has_more:
            res = self.session.post(ANALYST_NOTES_SEARCH_ENDPOINT, json=note_params)
            res.raise_for_status()
            data = res.json()
            total = data.get("counts").get("total")
            if data.get("counts").get("returned") > 0:
                for note in data["data"]:
                    attributes = note["attributes"]
                    msg = f'[ANALYST NOTES] Processing note "{attributes["title"]}"'
                    self.helper.connector_logger.info(msg)

                    attributes["attachments"] = []
                    if "attachment" in attributes and attributes.get(
                        "attachment"
                    ).endswith(".pdf"):
                        try:
                            result = self.get_analyst_note_attachment(note["id"])
                            if result:
                                attachment = {
                                    "name": attributes.get("attachment"),
                                    "content": result,
                                    "type": "pdf",
                                }
                                attributes["attachments"].append(attachment)
                            else:
                                msg = f"[ANALYST NOTES] No attachment found for note: {attributes['title']}"
                                self.helper.connector_logger.error(msg)
                        except requests.exceptions.HTTPError as err:
                            if not is_permanent_error(err):
                                raise
                            self.helper.connector_logger.warning(
                                "[ANALYST NOTES] PDF attachment not available, note imported without it",
                                {"note_id": note["id"], "error": str(err)},
                            )

                    elif (
                        pull_signatures
                        and "attachment" in attributes
                        and attributes.get("attachment")
                    ):
                        try:
                            result = self.get_attachment(note["id"])
                            if result:
                                attachment = {
                                    "name": attributes.get("attachment"),
                                    "content": result["rules"][0]["content"],
                                    "type": result["type"],
                                }
                                attributes["attachments"].append(attachment)
                            else:
                                msg = "[ANALYST NOTES] No attachment found"
                                self.helper.connector_logger.error(msg)
                        except requests.exceptions.HTTPError as err:
                            if "403" in str(err):
                                msg = "[ANALYST NOTES] Your API token does not have permission to pull Detection Rules"
                                self.helper.connector_logger.error(msg)
                            elif is_permanent_error(err):
                                self.helper.connector_logger.warning(
                                    "[ANALYST NOTES] Detection rule not available, note imported without it",
                                    {"note_id": note["id"], "error": str(err)},
                                )
                            else:
                                raise err
                        except (KeyError, IndexError):
                            self.helper.connector_logger.error(
                                "[ANALYST NOTES] Problem with API response for detection"
                                "rule for note {}. Rule will not be added".format(
                                    note["id"]
                                )
                            )

                    # Call /lookup api, check if 'events'
                    # if true, add events data used to create relationships in convert_and_send function
                    payload = {
                        "tagged_text": False,
                        "escape_html": False,
                        "serialization": "full",
                    }
                    res = self.session.post(
                        ANALYST_NOTES_LOOKUP_ENDPOINT + "/" + note["id"], json=payload
                    )
                    try:
                        res.raise_for_status()
                        lookup_data = res.json()
                    except requests.exceptions.HTTPError as err:
                        if not is_permanent_error(err):
                            raise
                        self.helper.connector_logger.warning(
                            "[ANALYST NOTES] Note lookup failed, note imported without its events",
                            {"note_id": note["id"], "error": str(err)},
                        )
                        lookup_data = {}
                    if lookup_data.get("attributes") and lookup_data["attributes"].get(
                        "events"
                    ):
                        note["events"] = lookup_data["attributes"]["events"]

                    notes.append(note)
                if total == len(notes):
                    has_more = False
                else:
                    note_params["from"] = data.get("next_offset")
            else:
                has_more = False
        return notes

    def get_risk_ip_addresses(self, limit: int = 1000, risk_threshold=65):
        """

        :param limit:
        :param risk_threshold:
        :return:
        """
        note_params = {
            "fields": "entity,risk,relatedEntities",
            "limit": limit,
            "riskScore": f"[{risk_threshold},)",  # for example [65,) which means riskScore >= 65
        }
        res = self.session.get(CONNECT_IP_SEARCH, params=note_params)
        res.raise_for_status()
        ip_addresses = []
        for ip_address in res.json()["data"]["results"]:
            ip_addresses.append(ip_address)
        return ip_addresses

    def get_attachment(self, doc_id: str) -> dict:
        """Pulls a hunting package from the detection rules API
        Args:
            * doc_id: ID of analyst note
        Returns:
            The string of the detection rule
        """
        query = {"filter": {"doc_id": f"{doc_id}"}, "limit": 1}

        res = self.session.post(DETECTION_SEARCH, json=query)
        res.raise_for_status()
        return res.json()["result"][0] if len(res.json()["result"]) > 0 else None

    def get_analyst_note_attachment(self, doc_id: str) -> str:
        """
        Returns the attachment associated with an analyst note
        :param doc_id:
        :return:
        """
        url = ANALYST_NOTES_ATTACHMENT_ENDPOINT + "/" + doc_id
        res = self.session.get(url)
        res.raise_for_status()
        return res.content

    def get_fusion_file(self, path: str) -> str:
        """Gets a fusion file provided a path
        Args:
            * path: fusion file path
        Returns
            The body of the file as a string
        """
        res = self.session.get(
            FUSION_FILE_BASE, params={"path": path}, timeout=FUSION_TIMEOUT
        )
        res.raise_for_status()
        return res.text

    def get_threat_actors(self) -> set:
        """Gets a list of all threat actors from fusion/file
        Returns:
            The threat actors as a set
        """
        res = self.get_fusion_file(THREAT_ACTOR_PATH)
        ret = set()
        for entity in json.loads(res):
            ret.add(entity["entity"])
        return ret

    def get_risk_list_CSV(self, path: string) -> io.StringIO:
        res = self.get_fusion_file(path)
        buffer = io.StringIO(res)

        return buffer

    def get_risk_score(self, type: str, value: str) -> int:
        """Gets risk score for an indicator
        Args:
            * type: indicator type
            * value: indicator value
        Returns:
            The risk score as an int
        """
        indicator_params = {"fields": "risk"}
        value_indicator = parse.quote(value, safe="")
        res = self.session.get(
            CONNECT_BASE + "/" + type + "/" + value_indicator, params=indicator_params
        )
        res.raise_for_status()
        return res.json()["data"]["risk"]["score"]

    def get_threat_maps(self):
        """
        Get threat maps for an organization
        :return: List of threat map for Threat actor and Malware for an organization
        """
        res = self.session.get(THREAT_MAPS_PATH)
        res.raise_for_status()

        threat_maps_list = res.json()["data"]

        return threat_maps_list

    def get_entities_mapped(self, path: string):
        res = self.session.post(API_BASE + path, json={})
        res.raise_for_status()

        threat_map_data = res.json()["data"]["threat_map"]

        return threat_map_data

    def get_entities_links(self, entities_id: list, sources: list = None):
        # The Links API accepts at most 100 entities per request,
        # so all mapped entities are enriched in batches of 100.
        entity_links = []
        any_success = False
        had_failure = False
        self.last_links_batch_failed = False
        for batch_start in range(0, len(entities_id), 100):
            entities_batch = entities_id[batch_start : batch_start + 100]
            try:
                payload = (
                    {"entities": entities_batch, "filters": {"sources": sources}}
                    if sources
                    else {"entities": entities_batch}
                )
                res = self.session.post(LINKS_PATH, json=payload)
                res.raise_for_status()

                try:
                    response_json = res.json()
                except ValueError as err:
                    had_failure = True
                    self.helper.connector_logger.warning(
                        "[API] Invalid JSON response from Links API",
                        meta={
                            "url": LINKS_PATH,
                            "error": str(err),
                            "error_response": res.text[:500],
                        },
                    )
                    continue

                data = (
                    response_json.get("data")
                    if isinstance(response_json, dict)
                    else None
                )
                if not isinstance(data, list):
                    had_failure = True
                    self.helper.connector_logger.warning(
                        "[API] Unexpected payload format from Links API",
                        meta={
                            "url": LINKS_PATH,
                            "error_response": str(response_json)[:500],
                        },
                    )
                    continue

                entity_links.extend(data)
                any_success = True
            except requests.RequestException as err:
                had_failure = True
                error_detail = None
                if err.response is not None:
                    try:
                        error_response = err.response.json()
                        if (
                            isinstance(error_response, dict)
                            and "message" in error_response
                        ):
                            error_detail = str(error_response["message"])[:500]
                        else:
                            error_detail = str(error_response)[:500]
                    except ValueError:
                        error_detail = err.response.text[:500]
                log_meta = {"url": LINKS_PATH, "error": str(err)}
                if error_detail is not None:
                    log_meta["error_response"] = error_detail
                self.helper.connector_logger.warning(
                    "[API] Error while fetching data from Links API",
                    meta=log_meta,
                )
                continue
        self.last_links_batch_failed = had_failure
        if had_failure and not any_success:
            return None
        return entity_links

    def get_entity_aliases(self, entity_id: str) -> list:
        """Fetches known alternate names ("AKA") for a Recorded Future entity.

        Uses the Entity Match API, which exposes the entity's well-known
        alternative names and full alias list. These are mapped to the STIX
        `aliases` property so OpenCTI can deduplicate Threat Actors and
        Intrusion Sets coming from other feeds using short group names.

        Args:
            * entity_id: Recorded Future entity ID
        Returns:
            A deduplicated list of alias names, excluding empty values.
            Returns an empty list when no alias is found or on API error.
        """
        try:
            value_entity_id = parse.quote(entity_id, safe="")
            res = self.session.get(f"{ENTITY_MATCH_PATH}/{value_entity_id}")
            res.raise_for_status()
            attributes = res.json().get("data", {}).get("attributes", {})
        except requests.RequestException as err:
            self.helper.connector_logger.warning(
                "[API] Unable to fetch aliases for entity",
                {"entity_id": entity_id, "error": str(err)},
            )
            return []

        aliases = []
        for alias in (attributes.get("common_names") or []) + (
            attributes.get("alias") or []
        ):
            if alias and alias not in aliases:
                aliases.append(alias)
        return aliases

    def check_vul_entitlement(self):
        try:
            response = self.session.head(VULNERABILITY_RISKLIST)
            response.raise_for_status()
            self.helper.connector_logger.info(
                "[CHECK VULN ENTITLEMENT] User has access to the Vulnerability module"
            )
            return True
        except (
            requests.exceptions.HTTPError,
            requests.exceptions.RequestException,
        ) as e:
            self.helper.connector_logger.info(
                "[CHECK VULN ENTITLEMENT] User does not have access to the Vulnerability module",
                {"error": e},
            )
        except Exception as err:
            self.helper.connector_logger.error(
                "[CHECK VULN ENTITLEMENT] API access validation hit error. Assuming no access to the Vulnerability module",
                {"error": err},
            )
        return False
