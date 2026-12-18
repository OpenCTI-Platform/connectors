"""Import of the hosts running an exposed offensive AI agent."""

from collections.abc import Generator, Iterable

from connector.data_processors.base_processor import OffensiveAgencyProcessor
from connectors_sdk.models import BaseIdentifiedObject
from offensive_agency_client.models import Agent, Host, Page

HostsData = tuple[list[Agent], Iterable[Page[Host]]]


class HostsProcessor(OffensiveAgencyProcessor):
    """Import the IPs seen since the last run, one bundle per page."""

    work_name = "Offensive Agency hosts"

    def collect(self) -> HostsData:
        """Fetch the agent catalog and the hosts seen since the checkpoint day.

        Returns:
            The agents, and a generator of host pages.
        """
        since = self._since(self.state.hosts_ref_day)
        self.logger.info("Fetching hosts", meta={"last_seen_from": since.isoformat()})
        agents = self.client.get_agents()
        return agents, self.client.iter_hosts(since, self._level_filter())

    def transform(
        self, data: HostsData
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert each page of hosts into a bundle.

        CDN fronts are skipped: their IP is shared by many unrelated sites, the
        domain name carries the detection instead.

        Args:
            data: The agents and the host pages returned by `collect`.

        Yields:
            The objects of one page, with the author and the marking.
        """
        agents, pages = data
        converter = self._converter(agents)

        def convert(host: Host) -> list[BaseIdentifiedObject]:
            if host.network.kind == "cdn":
                self.logger.debug("CDN front skipped", meta={"ip": host.ip})
                return []
            return converter.convert_host(host)

        def save_checkpoint(day: str) -> None:
            self.state.hosts_ref_day = day

        yield from self._bundles(pages, convert, lambda host: host.ip, save_checkpoint)
