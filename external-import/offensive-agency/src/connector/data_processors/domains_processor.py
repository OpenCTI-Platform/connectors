"""Import of the domain names serving an exposed offensive AI agent."""

from collections.abc import Generator, Iterable

from connector.data_processors.base_processor import OffensiveAgencyProcessor
from connectors_sdk.models import BaseIdentifiedObject
from offensive_agency_client.models import Agent, Domain, Page

DomainsData = tuple[list[Agent], Iterable[Page[Domain]]]


class DomainsProcessor(OffensiveAgencyProcessor):
    """Import the domain names seen since the last run, one bundle per page."""

    work_name = "Offensive Agency domain names"

    def collect(self) -> DomainsData:
        """Fetch the agent catalog and the domain names seen since the checkpoint day.

        Returns:
            The agents, and a generator of domain name pages.
        """
        since = self._since(self.state.domains_ref_day)
        self.logger.info(
            "Fetching domain names", meta={"last_seen_from": since.isoformat()}
        )
        agents = self.client.get_agents()
        return agents, self.client.iter_domains(since, self._level_filter())

    def transform(
        self, data: DomainsData
    ) -> Generator[list[BaseIdentifiedObject], None, None]:
        """Convert each page of domain names into a bundle.

        Args:
            data: The agents and the domain name pages returned by `collect`.

        Yields:
            The objects of one page, with the author and the marking.
        """
        agents, pages = data
        converter = self._converter(agents)

        def save_checkpoint(day: str) -> None:
            self.state.domains_ref_day = day

        yield from self._bundles(
            pages,
            converter.convert_domain,
            lambda domain: domain.name,
            save_checkpoint,
        )
