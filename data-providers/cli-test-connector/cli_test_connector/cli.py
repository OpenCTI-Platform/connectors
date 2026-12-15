"""Command line: run one installed data provider from a start date, in one process."""

import argparse
import logging
from collections.abc import Sequence
from pathlib import Path

from pydantic import ValidationError

from shared.config import load_config
from cli_test_connector.loading import (
    EnvFileMissingError,
    SettingsError,
    build_provider,
    describe_settings_error,
    load_env_file,
)
from cli_test_connector.logs import configure_logging, error_line
from cli_test_connector.output import BundleWriter, NativeWriter
from cli_test_connector.providers import (
    UnknownProviderError,
    find_provider_class,
    installed_entry_points,
    installed_provider_names,
)
from cli_test_connector.run import run
from cli_test_connector.settings import ToolSettings
from cli_test_connector.start_date import InvalidStartDateError, parse_start_date

LOGGER = logging.getLogger(__name__)

EXIT_OK = 0
EXIT_FAILED_ELEMENTS = 1
"""Some ids failed, or the poll did."""
EXIT_NOT_RUN = 2
"""The run could not start: usage, settings, env file, provider or date."""


def positive_int(value: str) -> int:
    try:
        number = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(f"not a whole number: {value!r}") from None
    if number < 1:
        raise argparse.ArgumentTypeError(f"must be at least 1: {value!r}")
    return number


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="cli-test-connector",
        description=(
            "Run one data provider end to end (poll, extract, transform) from a start "
            "date, or extract and transform one element by its id, and save each bundle "
            "as a JSON file."
        ),
    )
    parser.add_argument(
        "provider", nargs="?", help="name of the provider, as in its entry point: crowdstrike-actor"
    )
    parser.add_argument("--since", help="start date, ISO 8601: a date without time zone is UTC")
    parser.add_argument(
        "--id",
        help=(
            "id of one element to extract and transform, without polling: cannot be "
            "combined with --since nor --limit"
        ),
    )
    parser.add_argument(
        "--limit", type=positive_int, help="extract and transform at most this many ids"
    )
    parser.add_argument(
        "--env-file",
        type=Path,
        help="env file to load instead of the .env of the current directory",
    )
    parser.add_argument(
        "--save-native",
        action="store_true",
        help="also save the native model returned by each extract, next to the bundle files",
    )
    parser.add_argument("--list", action="store_true", help="list the installed providers, exit")
    return parser


def main(argv: Sequence[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    configure_logging("INFO")

    if args.list:
        names = installed_provider_names(installed_entry_points())
        if names:
            print("\n".join(names))
        else:
            print("No provider is installed in the environment of the tool.")
        return EXIT_OK
    if args.provider is None:
        parser.error("the name of a provider is required (see --list)")
    if args.id is not None and args.since is not None:
        parser.error("--id and --since cannot be combined: an id is extracted without polling")
    if args.id is not None and args.limit is not None:
        parser.error("--id and --limit cannot be combined: --id processes one element")
    if args.id is None and args.since is None:
        parser.error("--since or --id is required, for example --since 2026-12-01")

    try:
        provider_class = find_provider_class(args.provider, installed_entry_points())
    except UnknownProviderError as error:
        LOGGER.error("%s", error)
        return EXIT_NOT_RUN
    except Exception as error:
        LOGGER.error("Could not load the provider %s: %s", args.provider, error_line(error))
        LOGGER.debug("Traceback of the provider load", exc_info=error)
        return EXIT_NOT_RUN
    since = None
    if args.since is not None:
        try:
            since = parse_start_date(args.since)
        except InvalidStartDateError as error:
            LOGGER.error("%s", error)
            return EXIT_NOT_RUN

    try:
        load_env_file(args.env_file)
    except EnvFileMissingError as error:
        LOGGER.error("%s", error)
        return EXIT_NOT_RUN
    try:
        tool = load_config(ToolSettings)
    except ValidationError as error:
        LOGGER.error("%s", describe_settings_error(error, "tool settings"))
        return EXIT_NOT_RUN
    configure_logging(tool.log_level)

    try:
        provider = build_provider(provider_class)
    except SettingsError as error:
        LOGGER.error("%s", error)
        return EXIT_NOT_RUN
    except Exception as error:
        LOGGER.error("Could not build the provider: %s", error_line(error))
        LOGGER.debug("Traceback of the provider build", exc_info=error)
        return EXIT_NOT_RUN

    writer = BundleWriter(tool.output_dir, args.provider)
    native_writer = NativeWriter(tool.output_dir, args.provider) if args.save_native else None
    try:
        result = run(
            provider,
            since,
            writer.write,
            limit=args.limit,
            native_sink=native_writer.write if native_writer else None,
            ids=None if args.id is None else [args.id],
        )
    except Exception as error:
        LOGGER.error("The poll failed, no file written: %s", error_line(error))
        LOGGER.debug("Traceback of the poll", exc_info=error)
        return EXIT_FAILED_ELEMENTS
    return result.exit_code
