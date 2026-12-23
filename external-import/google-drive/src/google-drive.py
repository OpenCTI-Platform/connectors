import io
import sys
import time
import traceback
from base64 import b64encode
from datetime import datetime
from pathlib import Path

import pytz
import stix2
from connectors_sdk import ConfigValidationError
from google.oauth2 import service_account
from googleapiclient.discovery import build
from googleapiclient.http import MediaIoBaseDownload
from pycti import OpenCTIConnectorHelper, Report
from pydantic import ValidationError
from settings import ConnectorSettings


def escape_query_value(value: str) -> str:
    """Escape a value inserted between single quotes in a Drive query."""
    return value.replace("\\", "\\\\").replace("'", "\\'")


class GoogleDrive:
    def __init__(self):
        # Instantiate the connector helper from config
        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())
        google_drive_report_marking = self.config.google_drive.report_marking.lower()
        self.default_marking = stix2.TLP_GREEN
        # Only change to new marking definition if it matches the naming convention
        if (
            google_drive_report_marking == "tlp:clear"
            or google_drive_report_marking == "tlp:white"
        ):
            self.default_marking = stix2.TLP_WHITE
        elif google_drive_report_marking == "tlp:green":
            self.default_marking = stix2.TLP_GREEN
        elif google_drive_report_marking == "tlp:amber":
            self.default_marking = stix2.TLP_AMBER
        elif google_drive_report_marking == "tlp:red":
            self.default_marking = stix2.TLP_RED

        # Create the identity
        self.identity = self.helper.api.identity.create(
            type="Organization", name=self.config.google_drive.report_author
        )

    def get_interval(self):
        return int(self.config.connector.duration_period.total_seconds())

    def build_credentials(self):
        private_key = self.config.google_drive.private_key.get_secret_value()
        # The catalog password field strips line breaks: users paste the escaped
        # value of the JSON key, so restore the real line breaks.
        if "\n" not in private_key:
            private_key = private_key.replace("\\n", "\n")
        return {
            "type": "service_account",
            "project_id": self.config.google_drive.project_id,
            "private_key_id": (
                self.config.google_drive.private_key_id.get_secret_value()
                if self.config.google_drive.private_key_id
                else None
            ),
            "private_key": private_key,
            "client_email": self.config.google_drive.client_email,
            "client_id": self.config.google_drive.client_id,
            "auth_uri": "https://accounts.google.com/o/oauth2/auth",
            "token_uri": "https://oauth2.googleapis.com/token",
            "auth_provider_x509_cert_url": "https://www.googleapis.com/oauth2/v1/certs",
            "client_x509_cert_url": self.config.google_drive.client_x509_cert_url,
            "universe_domain": "googleapis.com",
        }

    def send_bundle(self, work_id: str, serialized_bundle: str) -> None:
        try:
            self.helper.send_stix2_bundle(
                serialized_bundle,
                work_id=work_id,
            )
        except Exception as e:
            self.helper.log_error(f"Error while sending bundle: {e}")

    def process_file(self, work_id, item, data):
        title = Path(item["name"]).stem
        created = item["createdTime"]
        modified = item["modifiedTime"]
        report = stix2.Report(
            id=Report.generate_id(title, created),
            name=title,
            published=created,
            created=created,
            modified=modified,
            report_types=[self.config.google_drive.report_type],
            labels=self.config.google_drive.report_labels,
            created_by_ref=self.identity["standard_id"],
            object_marking_refs=[self.default_marking],
            object_refs=[self.identity["standard_id"]],
            x_opencti_files=[
                {
                    "name": item["name"],
                    "data": b64encode(data).decode("utf-8"),
                    "mime_type": item["mimeType"],
                }
            ],
            allow_custom=True,
        )
        bundle = self.helper.stix2_create_bundle([report])
        self.helper.log_info("Sending event STIX2 bundle")
        self.helper.send_stix2_bundle(bundle, work_id=work_id)

    def process(self):
        current_state = self.helper.get_state()
        last_file_processed = None
        if current_state is not None and "last_file_processed" in current_state:
            last_file_processed = current_state["last_file_processed"]
            self.helper.log_info("Connector last run: " + last_file_processed)
        else:
            self.helper.log_info("Connector has never run")

        self.helper.log_info("Building credentials...")
        credentials = service_account.Credentials.from_service_account_info(
            self.build_credentials(), scopes=["https://www.googleapis.com/auth/drive"]
        )
        service = build("drive", "v3", credentials=credentials)
        self.helper.log_info("Finding the root folder...")
        folder_id = (
            service.files()
            .list(
                q="mimeType = 'application/vnd.google-apps.folder' and name = '"
                + escape_query_value(self.config.google_drive.folder_name)
                + "'",
                pageSize=10,
                fields="nextPageToken, files(id, name)",
            )
            .execute()
        )
        folder_id_result = folder_id.get("files", [])
        if len(folder_id_result) == 0:
            raise ValueError("Folder not found")
        id = folder_id_result[0].get("id")
        if last_file_processed is not None:
            q = (
                "'"
                + id
                + "' in parents and modifiedTime > '"
                + last_file_processed
                + "'"
            )
        else:
            q = "'" + id + "' in parents"
        self.helper.log_info("Fetching files with query: " + q)
        results = (
            service.files()
            .list(
                q=q,
                pageSize=1000,
                fields="nextPageToken, files(id, name, modifiedTime, createdTime, mimeType)",
                orderBy="modifiedTime asc",
            )
            .execute()
        )
        items = results.get("files", [])
        if len(items) > 0:
            self.helper.log_info(
                "Returned " + str(len(items)) + " files, processing..."
            )
            now = datetime.now(pytz.UTC)
            friendly_name = "Google Drive run @ " + now.astimezone(pytz.UTC).isoformat()
            work_id = self.helper.api.work.initiate_work(
                self.helper.connect_id, friendly_name
            )
            for item in items:
                if item["mimeType"] in self.config.google_drive.types:
                    self.helper.log_info(
                        "Processing file (name="
                        + item["name"]
                        + ", type="
                        + item["mimeType"]
                    )
                    request = service.files().get_media(fileId=item["id"])
                    file = io.BytesIO()
                    downloader = MediaIoBaseDownload(file, request)
                    done = False
                    while done is False:
                        status, done = downloader.next_chunk()
                    self.process_file(work_id, item, file.getvalue())
                    self.helper.set_state({"last_file_processed": item["modifiedTime"]})
                    self.helper.log_info(
                        "File processed, setting last_file_processed state to "
                        + item["modifiedTime"]
                    )
                else:
                    self.helper.log_info(
                        "Ignoring filtered type file (name="
                        + item["name"]
                        + ", type="
                        + item["mimeType"]
                    )
            message = (
                "Connector successfully run ("
                + str(len(items))
                + " file(s) have been processed"
            )
            self.helper.log_info(message)
            self.helper.api.work.to_processed(work_id, message)
        else:
            self.helper.log_info("Returned 0 files")

    def run(self):
        get_run_and_terminate = getattr(self.helper, "get_run_and_terminate", None)
        if callable(get_run_and_terminate) and self.helper.get_run_and_terminate():
            self.process()
            self.helper.force_ping()
        else:
            while True:
                self.process()
                time.sleep(self.get_interval())


def main():
    try:
        connector = GoogleDrive()
        connector.run()
    except ConfigValidationError as exc:
        # The raw validation error embeds the input values, secrets included:
        # print only the field paths and error types.
        print("Error validating configuration.", file=sys.stderr)
        if isinstance(exc.__cause__, ValidationError):
            for error in exc.__cause__.errors(
                include_input=False, include_context=False, include_url=False
            ):
                field = ".".join(str(part) for part in error["loc"])
                print(field, error["type"], sep=": ", file=sys.stderr)
        sys.exit(1)
    except Exception:
        # Full traceback for unexpected failures.
        traceback.print_exc()
        sys.exit(1)


if __name__ == "__main__":
    main()
