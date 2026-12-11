"""Shared client API class for common subentity fetching methods."""

import logging
from typing import Any

from connector.src.custom.client_api.client_api_base import BaseClientAPI
from connector.src.utils.api_engine.exceptions.api_http_error import ApiHttpError

LOG_PREFIX = "[FetcherShared]"
# GTI answers 403 "Invalid relationship" when the API key's licence does not
# cover a relationship for a collection type. The answer does not change during
# a run, so the relationship is not requested again.
FORBIDDEN_STATUS = 403


class ClientAPIShared(BaseClientAPI):
    """Shared client API class for common subentity fetching methods."""

    def __init__(
        self,
        config: Any,
        logger: logging.Logger,
        api_client: Any = None,
        fetcher_factory: Any = None,
    ):
        """Initialize Shared Client API."""
        super().__init__(config, logger, api_client, fetcher_factory)
        # (collection type, sub-entity type) pairs GTI refused during this run
        self._refused_relationships: set[tuple[str, str]] = set()

    async def fetch_subentities(
        self,
        entity_name: str,
        entity_id: str,
        subentity_types: list[str],
        collection_type: str | None = None,
    ) -> dict[str, list[Any]]:
        """Fetch related subentities with full payloads from the API.

        Args:
            entity_name (str): The name of the entity.
            entity_id (str): The ID of the entity.
            subentity_types (list[str]): The type of subentities to fetch.
            collection_type (str | None): The entity's collection type, used to
                remember the relationships GTI refuses for it.

        Returns:
            dict[str, list[Any]]: Related subentities grouped by type.

        """
        subentities: dict[str, list[Any]] = {}
        total_collection_calls = 0

        relationships_fetcher = self.fetcher_factory.create_fetcher_by_name(
            "relationships", base_url=self.config.api_url.unicode_string()
        )
        try:
            collection_type = collection_type or self._collection_type(entity_id)
            for subentity_type in subentity_types:
                if (collection_type, subentity_type) in self._refused_relationships:
                    continue
                all_entities: list[Any] = []

                params = {
                    entity_name: entity_id,
                    "entity_type": subentity_type,
                    "limit": 40,
                }

                try:
                    async for page_data in self._paginate_with_cursor(
                        relationships_fetcher, params, f"{subentity_type} relationships"
                    ):
                        total_collection_calls += 1
                        if isinstance(page_data, list):
                            all_entities.extend(page_data)
                        elif isinstance(page_data, dict) and "data" in page_data:
                            data = page_data["data"]
                            if isinstance(data, list):
                                all_entities.extend(data)
                            elif isinstance(data, dict):
                                all_entities.append(data)
                        elif isinstance(page_data, dict):
                            all_entities.append(page_data)

                except Exception as e:
                    http_error = self._http_error(e)
                    if http_error and http_error.status_code == FORBIDDEN_STATUS:
                        self._refused_relationships.add(
                            (collection_type, subentity_type)
                        )
                        self.logger.warning(
                            "GTI refused a relationship, likely not covered by the "
                            "API key licence: it is skipped for the rest of the run",
                            {
                                "prefix": LOG_PREFIX,
                                "collection_type": collection_type,
                                "subentity_type": subentity_type,
                                "error": str(http_error),
                            },
                        )
                    else:
                        self.logger.debug(
                            "Error fetching relationships",
                            {
                                "prefix": LOG_PREFIX,
                                "subentity_type": subentity_type,
                                "error": str(e),
                            },
                        )

                if all_entities:
                    typed_entities = self._deserialize_subentities(
                        subentity_type, all_entities
                    )
                    self.logger.info(
                        "Retrieved related entities",
                        {
                            "prefix": LOG_PREFIX,
                            "count": len(typed_entities),
                            "subentity_type": subentity_type,
                            "entity_name": entity_name,
                            "entity_id": entity_id,
                        },
                    )
                    subentities[subentity_type] = typed_entities
                else:
                    self.logger.debug(
                        "No related entities found",
                        {
                            "prefix": LOG_PREFIX,
                            "subentity_type": subentity_type,
                            "entity_name": entity_name,
                            "entity_id": entity_id,
                        },
                    )

        except Exception as e:
            self.logger.error(
                "Failed to gather relationships",
                {
                    "prefix": LOG_PREFIX,
                    "entity_name": entity_name,
                    "entity_id": entity_id,
                    "error": str(e),
                },
            )
            return {entity_type: [] for entity_type in subentity_types}
        else:
            self.logger.info(
                "Finished gathering relationships",
                {
                    "prefix": LOG_PREFIX,
                    "entity_name": entity_name,
                    "entity_id": entity_id,
                },
            )
            return subentities

    @staticmethod
    def _collection_type(entity_id: str) -> str:
        """Return the collection type of a GTI id, e.g. 'vulnerability' for 'vulnerability--cve-2025-1'."""
        return entity_id.split("--", 1)[0]

    @staticmethod
    def _http_error(error: BaseException) -> ApiHttpError | None:
        """Return the HTTP error behind a fetch error, if any."""
        current: BaseException | None = error
        while current is not None:
            if isinstance(current, ApiHttpError):
                return current
            current = current.__cause__ or current.__context__
        return None

    def _deserialize_subentities(
        self, subentity_type: str, entities: list[Any]
    ) -> list[Any]:
        """Deserialize related entities to their configured model when available."""
        try:
            fetcher = self.fetcher_factory.create_fetcher_by_name(
                subentity_type, base_url=self.config.api_url.unicode_string()
            )
            response_model = fetcher.config.response_model
        except Exception as e:
            self.logger.debug(
                "Could not create typed fetcher for related entities",
                {
                    "prefix": LOG_PREFIX,
                    "subentity_type": subentity_type,
                    "error": str(e),
                },
            )
            response_model = None

        deserialized_entities: list[Any] = []
        for entity in entities:
            if response_model and isinstance(entity, dict):
                try:
                    deserialized_entities.append(response_model.model_validate(entity))
                    continue
                except Exception as e:
                    self.logger.debug(
                        "Failed to deserialize related entity, keeping raw payload",
                        {
                            "prefix": LOG_PREFIX,
                            "subentity_type": subentity_type,
                            "error": str(e),
                        },
                    )
            deserialized_entities.append(entity)

        return deserialized_entities
