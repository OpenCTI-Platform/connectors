"""The calls of the library. All build the provider from the settings it reads in the process
environment. Loading a ``.env`` file and configuring the log are left to the caller."""

from datetime import UTC, datetime
from pathlib import Path

from provider_runner.loading import ProviderClass, build_provider, load_runner_settings
from provider_runner.output import BundleWriter, NativeWriter
from provider_runner.run import RunResult, run


def extract_since(
    provider_class: ProviderClass,
    since: datetime,
    output_path: Path,
    *,
    limit: int | None = None,
    save_native: bool = False,
) -> RunResult:
    """Poll once from ``since`` (UTC when it has no time zone), then extract, transform and
    write each id, the first ``limit`` ones when given. With ``save_native``, also write the
    native model of each element.

    Raises ``SettingsError`` on a missing or invalid setting, and lets through the errors of
    the build and of the poll. A failing id is logged and counted in the result."""
    if limit is not None and limit < 1:
        raise ValueError(f"limit must be at least 1: {limit}")
    if since.tzinfo is None:
        since = since.replace(tzinfo=UTC)
    provider = build_provider(provider_class)
    return run(
        provider,
        since,
        BundleWriter(output_path).write,
        limit=limit,
        native_sink=NativeWriter(output_path).write if save_native else None,
    )


def extract_id(
    provider_class: ProviderClass,
    id: str,
    output_path: Path,
    *,
    save_native: bool = False,
) -> RunResult:
    """Extract, transform and write the element ``id``, without polling. Errors are those of
    :func:`extract_since`."""
    provider = build_provider(provider_class)
    return run(
        provider,
        None,
        BundleWriter(output_path).write,
        native_sink=NativeWriter(output_path).write if save_native else None,
        ids=[id],
    )


def run_provider_from_env(provider_class: ProviderClass) -> RunResult:
    """:func:`extract_since` as the ``PROVIDER_RUNNER_*`` variables say (see
    :class:`~provider_runner.settings.RunnerSettings`): from now minus the lookback.

    It reads the environment only: load the ``.env`` file into it before the call."""
    settings = load_runner_settings()
    return extract_since(
        provider_class,
        datetime.now(UTC) - settings.lookback,
        settings.output_path,
        limit=settings.limit,
        save_native=settings.save_native,
    )
