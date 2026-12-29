import sys
import time
from datetime import datetime, timezone

from cape.cape import cuckoo, cuckooReport
from cape.telemetry import openCTIInterface
from pycti import OpenCTIConnectorHelper
from settings import ConnectorSettings


class CapeConnector:
    """Connector object"""

    def __init__(self):
        """Read in config variables"""

        self.config = ConnectorSettings()
        self.helper = OpenCTIConnectorHelper(config=self.config.to_helper_config())

        self.identity = self.helper.api.identity.create(
            type="Organization",
            name="CAPEv2 Sandbox",
            description="CAPEv2 Sandbox.",
        )["standard_id"]

        self.cape_api_url = self.config.cape.api_url
        self.cape_url = self.config.cape.base_url
        self.EnableNetTraffic = self.config.cape.enable_network_traffic
        self.EnableRegKeys = self.config.cape.enable_registry_keys
        self.verify_ssl = self.config.cape.verify_ssl
        self.start_id = self.config.cape.start_task_id
        self.report_score = self.config.cape.report_score
        self.create_indicators = self.config.cape.create_indicators

        self.cape_api: cuckoo = cuckoo(self.helper, self.cape_api_url, self.verify_ssl)

    def get_interval(self):
        """Returns the interval between two runs, in seconds"""
        return int(self.config.connector.duration_period.total_seconds())

    @property
    def first_run(self):
        """Checks if connector has run before"""
        current_state = self.helper.get_state()
        return current_state is None or "last_run" not in current_state

    def run(self):
        """Run connector on a schedule"""
        while True:
            if self.first_run:
                state = self.helper.get_state()
                self.helper.log_info("Connector has never run")
                self.helper.log_info("state=%s" % str(state))

                # Get Last Cape Task Pulled
                if not state:
                    current_task = 0
                else:
                    if "task" in state:
                        current_task = self.helper.get_state()["task"]
                    else:
                        current_task = 0

                # Check If starting Task > last task
                if self.start_id > current_task:
                    current_task = self.start_id
                    self.helper.set_state({"task": self.start_id})
            else:
                last_run = datetime.fromtimestamp(
                    self.helper.get_state()["last_run"], tz=timezone.utc
                ).strftime("%Y-%m-%d %H:%M:%S")
                self.helper.log_info("Connector last run: " + last_run)

                # Get Last Cape Task Pulled
                state = self.helper.get_state()
                self.helper.log_info(str(state))
                if not state:
                    current_task = 0
                    self.helper.log_info("Last Task ID (STATE): " + str(current_task))
                if "task" in state:
                    current_task = state["task"]
                    self.helper.log_info("Last Task ID (STATE): " + str(current_task))
                else:
                    current_task = 0

                # Check If starting Task > last task
                if self.start_id > current_task:
                    current_task = self.start_id
                    self.helper.set_state({"task": self.start_id})

            try:
                CapeTasks = (
                    self.cape_api.getCuckooTasks()
                )  # Pull List of tasks from the Cape API
            except Exception as err:
                self.helper.log_error("Error connecting to Cape API")
                self.helper.log_error(str(err))
                raise (err)

            for task in reversed(CapeTasks):
                if not task["status"] == "reported":
                    continue  # If task Has not reported Skip
                if not task["completed_on"]:
                    continue  # If task Has not completed Skip

                try:
                    if task["id"] > current_task:
                        taskSummary = cuckooReport(
                            self.cape_api.getTaskReport(task["id"])
                        )  # Pull Cape Report and Serialize
                        if not taskSummary:
                            continue  # If no report continue
                        if not taskSummary.info:
                            continue  # If no report.info continue - we really need this :)

                        self.helper.log_info(f"Processing Task {taskSummary.info.id}")
                        # Process and submit cape task as stix bundle
                        openCTIInterface(
                            taskSummary,
                            self.identity,
                            self.helper,
                            [],
                            self.create_indicators,
                            self.cape_url,
                            self.EnableNetTraffic,
                            self.EnableRegKeys,
                            self.report_score,
                        )
                        # Update last task pulled
                        self.helper.set_state({"task": taskSummary.info.id})

                        self.helper.log_info(f"Synced task {task['id']}")
                except Exception as e:
                    self.helper.log_error(
                        f"An error occurred fetching task {task['id']}; {str(e)}"
                    )

            self.helper.log_info("Finished grabbing Cape Reports")

            self.helper.log_info(
                f"Run Complete. Sleeping until next run in {self.get_interval()} seconds"
            )

            if self.helper.connect_run_and_terminate:
                self.helper.log_info("Connector stop")
                self.helper.force_ping()
                sys.exit(0)

            time.sleep(self.get_interval())


if __name__ == "__main__":
    try:
        connector = CapeConnector()
        connector.run()
    except Exception as e:
        raise e
