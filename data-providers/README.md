# Vision: one connector, many data providers

> Status: draft, v0.1 — proof of concept for #8446

## In a few words

Today every connector is a full application: it reads its configuration, talks to
OpenCTI, schedules its runs, keeps its state, sends bundles, logs, handles
errors... and, somewhere in the middle, does the only thing that is specific to
it: fetch data from a provider and map it to STIX.

The idea is to have **one single Connector application** that consumes
**provider-specific `StixDataProvider`s**. What we call a connector today is
reduced to its provider-specific business logic and becomes a `DataProvider`.

This scaffold only covers **external-import** connectors. The same logic could apply
to **internal-enrichment** and **stream** connectors.

A provider implements one class, `StixDataProvider`
([`shared/stix_data_provider.py`](shared/stix_data_provider.py)):

```python
from abc import ABC, abstractmethod
from dataclasses import dataclass
from datetime import datetime
from typing import Generic, Self

from pydantic import BaseModel
from pydantic_settings import BaseSettings
from stix2 import Bundle
from stix2.v21.base import _STIXBase21
from typing_extensions import TypeVar  # default= needs Python 3.13 in typing

from shared.transformer import StixObjectCreator

NativeDataModel = TypeVar("NativeDataModel", bound=BaseModel)
ProviderSettings = TypeVar("ProviderSettings", bound=BaseSettings)
# Position in the source: a date by default, anything Pydantic can serialize
# otherwise (an offset, an opaque marker, the list of ids already polled...).
Cursor = TypeVar("Cursor", default=datetime)


@dataclass(frozen=True)
class PollResult(Generic[Cursor]):
    """New ids found by a poll, and the cursor to start the next poll from."""

    ids: list[str]
    next_cursor: Cursor


class StixDataProvider(ABC, Generic[NativeDataModel, ProviderSettings, Cursor]):
    @property
    @abstractmethod
    def name(self) -> str:
        """Display name of the provider (source and stream), for the connector."""

    @abstractmethod
    def poll_new_ids(self, cursor: Cursor | None) -> PollResult[Cursor]:
        """Return the ids new since ``cursor`` (``None`` on the first run)."""

    @abstractmethod
    def extract(self, id: str) -> NativeDataModel:
        """Return the payload of ``id``, in the provider's native model."""

    @abstractmethod
    def get_object_creators(self) -> list[StixObjectCreator[NativeDataModel, _STIXBase21]]:
        """The object creators of the stream, one per STIX object type."""

    @abstractmethod
    def add_relationships(self, data: NativeDataModel, bundle: Bundle) -> Bundle:
        """Return ``bundle`` with the relationships between its objects added."""

    def transform(self, data: NativeDataModel) -> Bundle:
        """Run every creator, put their objects in one bundle, add the relationships."""

    @classmethod
    @abstractmethod
    def from_settings(cls, config: ProviderSettings) -> Self: ...

    @classmethod
    @abstractmethod
    def get_settings_type(cls) -> type[ProviderSettings]: ...
```

`get_settings_type` gives the settings class without building the provider, so a
caller can load the settings before calling `from_settings`.

Its transform runs in two phases
([`shared/transformer.py`](shared/transformer.py)), every part reading the
native model directly. First the objects: one object creator per STIX object
type of the stream, each returning the objects of its type; creators build no
relationship and do not depend on each other. Then the relationships: the
provider's `add_relationships` gets the native model and the bundle of every
created object, finds the objects to link in the bundle by STIX type and
properties, and returns the bundle with the relationships added, usually by
calling one small link function per pair of object kinds. The native model is
needed because the objects alone do not say whether a family was used or
developed, nor whether a country is an origin or a target. The bundle holds
only the objects and the relationships: no header, no shared identity and no
STIX extension. A creator
is compulsory or nice-to-have: a compulsory one that raises fails the element
(`TransformError`), a nice-to-have one is logged and adds nothing, and the link
functions then find nothing to link.

```python
class StixObjectCreator(ABC, Generic[NativeDataModel, StixObject]):  # a stix2.v21 class
    criticality: ClassVar[Criticality] = Criticality.COMPULSORY

    @abstractmethod
    def transform(self, item: NativeDataModel) -> list[StixObject]: ...


# e.g.
def get_object_creators(self) -> list[StixObjectCreator[CrowdStrikeActor, _STIXBase21]]:
    return [IntrusionSetCreator(), LocationsCreator(), MalwareCreator()]

def add_relationships(self, data: CrowdStrikeActor, bundle: Bundle) -> Bundle:
    relationships = [
        *link_locations_to_intrusion_set(data, bundle),
        *link_malware_to_intrusion_set(data, bundle),
    ]
    return Bundle(objects=[*bundle.get("objects", []), *relationships])
```

And the connector itself is the same few lines for every source
([`connector.py`](connector.py)); only the provider changes:

```python
from shared.external_import_connector import ExternalImportConnector
from shared.stix_data_provider import StixDataProvider
from shared.config import load_config

from provider.fake_data_provider import FakeDataProvider, FakeProviderSettings

if __name__ == "__main__":
    settings = load_config(settings_class=FakeProviderSettings)

    provider: StixDataProvider = FakeDataProvider.from_settings(config=settings)

    connector = ExternalImportConnector()

    connector.run(provider=provider)
```

This objective of narrowing the Provider perimeter to its minimum are mainly :
- Make external contribution easier by not forcing them to understand OpenCTI internal logic
- Make this part easier to test for the exact same reasons
- Remove code duplication from the code base

## Responsibilities

### `StixDataProvider` — provider specific

A data provider only does three things, and gives its `name` to the connector
(see [`shared/stix_data_provider.py`](shared/stix_data_provider.py)):

| Step | Method | Responsibility |
|------|--------|----------------|
| Poll | `poll_new_ids(cursor)` | Return the ids of the elements created or updated since the cursor, and the next cursor |
| Extract | `extract(id)` | Retrieve the payload of one id, in the provider's `NativeDataModel` (a Pydantic model) |
| Transform | `transform(data)` | Convert this payload into a valid STIX `Bundle` — a pure function, no API call |

In the transform, the main object or a *compulsory* part failing fails the
item; a *nice-to-have* part failing is logged and adds nothing, and the link
rules find none of its objects to link.

A provider knows nothing about OpenCTI: its inputs are its own settings and the
provider's API, its output is an industry standard, STIX 2.1. Its transform:

- is **pure**: it reads only the native model, never the source, the clock or
  another service. `created` and `modified` come from the native model when it
  has them; ids are left to `stix2` (the connector rewrites them anyway);
- builds every object with the **`stix2` library**, never as a dict;
- outputs **standard STIX 2.1**, with no extension, and creates no custom property.
  What STIX 2.1 cannot express is not carried by the bundle. An object taken from a
  reference source (such as a MITRE ATT&CK attack pattern from a shared store) is
  passed through as it is, with the custom properties it already has;
- sets **no author, marking nor confidence**: the connector adds them;
- builds **each object once** per element, even when several native fields
  name it, and each relationship from the native field that states it, with a
  relationship type STIX 2.1 suggests for its source and target.

Its tests check compliance with
`shared.stix_compliance.compliance_errors(bundle)`: the bundle passes the
OASIS validator, holds no relationship of a type STIX does not suggest, and no
custom property or object, except on the objects passed to it as
`passed_through` (the ids of the objects taken from a reference source).

### Single Connector — generic, written once

Everything else belongs to the connector
(see [`shared/external_import_connector.py`](shared/external_import_connector.py)):

- loading and validating the settings (connector + provider);
- scheduling the runs and persisting the cursor between them;
- OpenCTI-specific post-processing: converting the bundle to OpenCTI properties and
  types, author identity, TLP marking, deterministic STIX ids;
- registering works, sending bundles, logging, metrics, error handling.

## Why

- **Easier external contribution.** A contributor only needs to know the
  provider's API and STIX. No OpenCTI internals, no `pycti`, no work/state
  management to learn, so contributions are smaller, easier to review and to test.
- **No more duplicated code and logic.** Scheduling, state, author, markings,
  bundle sending... are written, tested and fixed once instead of in hundreds of
  connectors, each with its own variant and its own bugs.
- **Consistent behaviour.** Every source gets the same configuration model,
  the same logs, the same error handling and the same fixes at the same time.
- **Testable providers.** Poll and extract are mockable, transform is pure: a
  provider can be fully tested from recorded payloads.

## Rollout strategy

### Create the Single Connector

80-90% of its logic already exists in the `connectors-sdk` (settings, scheduling, state, OpenCTI client helpers): it is
mostly assembling it around the `StixDataProvider` contract.

### Convert the 188 external-import connectors to become Data Providers

1. **In place step by step refactoring.** Existing connectors are refactored step by step to implement the `StixDataProvider` logic inside them, while still running as they do today. Once the provider is complete, the connector is moved to the SingleConnector and its own runtime code is deleted.
2. **Green field with AI assistance.** Using an AI agent the `StixDataProvider` logic is extracted from an existing connector to create a brand new provider
3. **Green field done by external contributor.** An external contributor willing to have a specific data source can convert it to the new `StixDataProvider` logic (helped by AI if they wish to). The external contributor should have privileged access to the data-source, either because they use it or because they are the provider of the data. DataProvider control can be fully automated on our side making code review safer and faster.

Those paths are of course not exclusive.

### The AI-assisted pipeline

Path 2 runs as four Claude Code agents (`.claude/agents/`), each run once per
connector or per stream, each writing only its own output:

```
external-import/<connector>/
   |
   v
data-source-analyst   --> data-providers/external-import/<connector>/datasource.yml
   |                       how the source is reached: client, auth, endpoints, licensing
   v
api-maturity-analyst  --> data-providers/external-import/<connector>/api-maturity.yml
   |                       per stream, levels 0-3 (see api-maturity-levels.md), used and available
   v
data-provider-builder --> data-providers/external-import/<connector>/<stream>/
   |  ^                    a provider package (poll_new_ids + extract), its tests,
   |  |                    and build-report.yml with the result of every check
   |  | "gaps": data the native model lacks (transform-report.yml)
   v  |
data-transformer-builder --> data-providers/external-import/<connector>/<stream>/
                           <package>/transform/ (transformer), its tests,
                           and transform-report.yml: mapping, discrepancies, checks
```

`data-provider-builder` only takes streams rated **available 3** (ids changed
after a date can be listed, and each element fetched by id). It replicates the
reference provider [`external-import/crowdstrike/actor/`](external-import/crowdstrike/actor/),
then installs the package in its own environment, type checks it, runs its unit
tests and, when the source is free or its credentials are set in the stream's
`.env`, its two integration tests (poll some ids, extract one). A failing
integration test is recorded in `build-report.yml`, it does not block.

`data-transformer-builder` then takes a built stream (its required checks
passed). It reads the connector code building that stream's objects and maps
each output to standard STIX 2.1, or leaves it to the connector (author,
markings, OpenCTI ids); it writes the transform and its tests, compliance
included. Two loops can send work back:

- **Native model gaps.** When the mapping needs data the native model does not
  carry, the transformer writes no code: it lists the gaps in
  `transform-report.yml` (`status: blocked`). Run `data-provider-builder` on
  the stream with `gaps` (e.g. `external-import/crowdstrike actor gaps`): it
  extends the model and `extract`, and records each gap as filled or not in
  `build-report.yml`. Then run the transformer again; gaps not filled become
  dropped data.
- **Discrepancies with STIX.** Data standard STIX 2.1 cannot express (an
  OpenCTI-only property, an observable type STIX does not define, a
  relationship type STIX does not suggest) does not stop the run. It is
  carried as an external reference (`source_name` = original field,
  `description` = value) or, failing that, a label, when the object has one;
  an observable property or an undefined object type is not carried; an
  unsuggested relationship type becomes `related-to`. Each case is listed in
  `discrepancies` in `transform-report.yml`: this is where the distance between
  OpenCTI STIX and standard STIX is measured. Data STIX already carries
  elsewhere is not a discrepancy: it is listed in `dropped`.

Each provider is a package with its own `pyproject.toml`, tested from its
directory:

```shell
cd external-import/<connector>/<stream>
cp .env.sample .env          # only for sources that need credentials
uv sync
uv run pytest -m "not integration"
uv run pytest -m integration -rs
```

### Finding a provider by name

Each provider package declares its entry point in the group
`stix_data_providers`, in its `pyproject.toml`:

```toml
[project.entry-points."stix_data_providers"]
crowdstrike-actor = "crowdstrike_actor.provider:CrowdStrikeActorsDataProvider"
```

The name is `<connector>-<stream>` in lower case, with hyphens (for example
`crowdstrike-actor`, `cvelistv5-cve`); two providers never share a name. The value
is the provider class. A tool reads the group with `importlib.metadata`, loads the
entry it wants and gets the class, without knowing the folder layout. The entry
points are read from the installed metadata, so a provider must be installed in
the environment, which an editable install does:

```shell
uv run --with-editable external-import/crowdstrike/actor python -c \
  "from importlib.metadata import entry_points; print([e.name for e in entry_points(group='stix_data_providers')])"
```

After adding or changing an entry point, run `uv sync` in the provider directory
once.

## Running a provider end to end

`data-providers/cli-test-connector/` runs one installed provider from a start date,
writes each bundle as a JSON file and logs each step, with no OpenCTI and no
state. Install the provider with `--with-editable` and name it by its entry point:

```shell
uv run --no-project --with-editable data-providers/cli-test-connector \
  --with-editable data-providers/external-import/vulnerability-lookup/vulnerability \
  cli-test-connector vulnerability-lookup-vulnerability --since 2026-12-01 --limit 2
```

See [`cli-test-connector/README.md`](cli-test-connector/README.md) for the settings (one
`.env` in the current directory), the output layout and the exit codes.

## Testing strategy

How a provider is tested depends on how it was created:

- **In-place migration.** The existing connector is put in the
  **XTM-Simulator** test harness before the first refactoring step. Each step
  is then checked against it: the connector must produce the same output
  before and after, so every step is proven safe. If needed unit-testing coverage can also be improved to minimize risks.
- **Case 1 : Filigran has access to the data source** Poll and Extract can be tested against the real API (at least during development phase). Tests can be kept light (short polls + querying a single element) so they can run in CI (or via **XTM-Simulator**)
- **Case 2 : Filigran does not have access to the data source, but the contributor has access** [TO BE CLARIFIED] find a way for the contributor to provide "Proof-Of-Test". Could be done with GitHub: the contributor could put their credentials in a private repository they own, which could trigger a GitHub Actions workflow on our side showing that Poll and Extract have been run but without providing its credentials.
- Transforms are pure functions, so they can be extensively unit tested; coverage should be 100%.
- **Drift prevention.** APIs might change over time. In production, each data
  provider declares its expected data format, its `NativeDataModel`, and every
  payload is validated against it. **Any discrepancy is monitored and reported
  (logs, metrics), so a drift is caught when it starts**, not when the bundles
  turn out wrong.

## Runtime

- The Single Connector and its data provider run inside a Docker image
  compatible with **XTM-Composer**, like the connectors today.
- Because a provider is only a contract with no runtime of its own, the same
  providers could run in other or future runtimes, for example a **shared
  runner** executing several providers.

## Propagating changes

There is a single application to maintain. A fix, a new feature or a change in
OpenCTI (new settings, new logging, new SDK version, security update) is made
once in the Single Connector and reaches every connector with very little
effort, instead of being ported to each connector one by one.

## Open questions

- Rate limits: the per-id `extract` is robust but may cost one API call per
  element; providers whose API returns full objects in bulk need a way to avoid
  the extra calls.
- Packaging: how providers are distributed and loaded by the Single Connector
  (one image per provider, plugins, ...), and how this fits the connector
  manager and catalog.
- Internal-enrichment and stream: what their provider contract looks like
  (an enrichment provider receives an entity instead of polling ids).
