"""EXTENSIONS.md lists every shared extension."""

from pathlib import Path

from shared.stix_extensions import ALL_EXTENSIONS

DOC = (Path(__file__).parent.parent / "EXTENSIONS.md").read_text()


def test_every_extension_is_documented_with_its_id_and_properties() -> None:
    for extension in ALL_EXTENSIONS:
        line = next(
            (line for line in DOC.splitlines() if f"`{extension.id}`" in line), None
        )
        assert line is not None, f"{extension.name} is not in EXTENSIONS.md"
        assert f"`{extension.object_type or extension.name}`" in line
        for name, _ in extension.properties:
            assert name in line, f"{extension.name}.{name} is not documented"
