# HOW TO use the Recorded Future client

`connectors_sdk.shared.recorded_future` holds what the connectors that read the Recorded
Future API (`https://api.recordedfuture.com`) share: the HTTP client, the pagination
helper, the licence module check and the authentication settings. It follows the TDR
[Provider-specific code shared by several connectors](../TDRs/2026-11-27-Provider_specific_code_shared_by_several_connectors.md).

It has no dependency other than the ones of `connectors-sdk` (`pydantic`, `requests`).

## Public API

```python
from connectors_sdk.shared.recorded_future import (
    RecordedFutureAuthConfigMixin,
    RecordedFutureClient,
)
```

- `RecordedFutureAuthConfigMixin`: the `token` setting (`SecretStr`, required). Surrounding
  whitespace is stripped and a blank
  value is refused as "not set", and the validation error never echoes the input. Add it
  to the connector's settings section, before the base config model:

  ```python
  class MyConnectorConfig(RecordedFutureAuthConfigMixin, BaseConfigModel):
      ...
  ```

- `RecordedFutureClient(token=..., connector_name=..., connector_version=...)`, built on
  `BaseClientApi` (timeout 60 s, 3 retries with backoff on 408, 429 and 5xx, optional
  rate limit). It sends `X-RFToken` and `User-Agent: OpenCTI-<connector>/<version>` on
  every request.
  - `get_json(path, params=None)` and `post_json(path, json=None, params=None)`: the
    parsed JSON body.
  - `paginate(path, params=None, limit=100)`: yields the results of each page of a
    `from` / `limit` endpoint (`params` must not set them), using `counts.total` and `counts.returned`. The results are
    `data`, or `data.results` when `data` is an object.
  - `has_module("vulnerability")`: `HEAD /v2/vulnerability/risklist`. `False` on a 403
    (module not in the licence), `True` otherwise.

`urllib3` does not retry a `POST`, so `post_json` is sent once.

## Errors

The client raises the standard `connectors-sdk` provider errors, so OpenCTI gets the
matching `api.*` code:

| Error (code) | Raised when |
|--------------|-------------|
| `ProviderApiAuthenticationError` (`api.authentication`) | HTTP 401: check the token |
| `ProviderApiAuthorizationError` (`api.authorization`) | HTTP 403: check the token or the licence module |
| `DataNotFoundError` (`data.not_found`, warning) | HTTP 404: Recorded Future has no data for this entity. A per-item miss, not a failure of the connector: catch it around the call |
| `ProviderApiRateLimitError` (`api.rate_limit`) | HTTP 429 after the retries |
| `ProviderApiServerError` (`api.server`) | HTTP 5xx after the retries |
| `ProviderApiTimeoutError` (`api.timeout`) | the request times out |
| `ProviderApiConnectionError` (`api.connection`) | the API cannot be reached (network, DNS, TLS) |
| `ProviderApiInvalidResponseError` (`api.invalid_response`) | any other 4xx, a body that is not JSON, a page with an unexpected shape or that does not advance |

The token never appears in a log or in an error message.

## Example: a connector built on the client

`internal-enrichment/recordedfuture-enrichment` subclasses `RecordedFutureClient` to add
its two enrichment calls (`rf_client/api_client.py`) and catches `DataNotFoundError`
to report an entity Recorded Future does not know as a warning.
