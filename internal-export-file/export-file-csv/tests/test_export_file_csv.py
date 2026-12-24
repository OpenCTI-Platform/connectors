"""Tests for the export-file-csv connector column-filtering logic.

The connector module (`src/main.py`) is loaded by path via importlib.
"""

import csv
import importlib.util
import io
import os
from unittest.mock import MagicMock

import pytest

_SRC = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src", "main.py"))
_spec = importlib.util.spec_from_file_location("export_file_csv", _SRC)
if _spec is None or _spec.loader is None:
    raise ImportError(f"Could not load main module from {_SRC}")
export_file_csv = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(export_file_csv)
ExportFileCsv = export_file_csv.ExportFileCsv


def _make_connector(add_bom=None):
    connector = ExportFileCsv.__new__(ExportFileCsv)
    connector.export_file_csv_delimiter = ";"
    connector.errors = []
    connector.helper = MagicMock()
    if add_bom is not None:
        connector.export_file_csv_add_bom = add_bom
    return connector


def _csv_headers(csv_text):
    return next(csv.reader(io.StringIO(csv_text), delimiter=";"))


class TestSelectExportColumns:
    def test_no_columns_returns_all(self):
        data_headers = ["a", "b", "c"]
        expected = [("a", "a", None), ("b", "b", None), ("c", "c", None)]
        assert ExportFileCsv._select_export_columns(data_headers, None) == expected
        assert ExportFileCsv._select_export_columns(data_headers, []) == expected

    def test_filters_and_preserves_order(self):
        data_headers = ["a", "b", "c", "d"]
        assert ExportFileCsv._select_export_columns(data_headers, ["c", "a"]) == [
            ("c", "c", None),
            ("a", "a", None),
        ]

    def test_maps_presentation_ids_to_export_keys(self):
        data_headers = ["from", "to", "relationship_type", "creators", "created_at"]
        columns = ["fromName", "toName", "relationship_type", "creator"]
        assert ExportFileCsv._select_export_columns(data_headers, columns) == [
            ("fromName", "from", None),
            ("toName", "to", None),
            ("relationship_type", "relationship_type", None),
            ("creator", "creators", None),
        ]

    def test_from_name_and_type_are_distinct_columns(self):
        # fromName and fromType both read the "from" endpoint but project
        # different sub-fields, so they must stay two distinct columns.
        data_headers = ["from", "to"]
        assert ExportFileCsv._select_export_columns(
            data_headers, ["fromName", "fromType"]
        ) == [
            ("fromName", "from", None),
            ("fromType", "from", "entity_type"),
        ]

    def test_deduplicates_exact_duplicate_columns(self):
        data_headers = ["from", "to"]
        assert ExportFileCsv._select_export_columns(
            data_headers, ["fromName", "fromName"]
        ) == [("fromName", "from", None)]

    def test_drops_columns_without_matching_key(self):
        data_headers = ["from", "to", "relationship_type"]
        assert ExportFileCsv._select_export_columns(
            data_headers, ["toName", "does_not_exist"]
        ) == [("toName", "to", None)]

    def test_falls_back_to_all_when_nothing_matches(self):
        # A non-empty request that resolves to nothing must not yield an empty
        # export; fall back to all columns.
        data_headers = ["from", "to"]
        assert ExportFileCsv._select_export_columns(
            data_headers, ["does_not_exist"]
        ) == [("from", "from", None), ("to", "to", None)]


class TestExportDictListToCsv:
    def test_custom_field_values_in_their_own_columns(self):
        connector = _make_connector()
        data = [
            {
                "name": "A",
                "customFieldValues": [
                    {"field_name": "x_opencti_cf_score", "int_value": 0},
                    {"field_name": "x_opencti_cf_tags", "select_values": ["a", "b"]},
                ],
            },
            {"name": "B", "customFieldValues": []},
        ]
        rows = list(
            csv.reader(
                io.StringIO(connector.export_dict_list_to_csv(data)), delimiter=";"
            )
        )
        assert rows[0] == ["name", "x_opencti_cf_score", "x_opencti_cf_tags"]
        assert rows[1][:2] == ["A", "0"]
        assert rows[1][2] == "a,b"
        assert rows[2] == ["B", "", ""]

    def test_custom_field_values_filtered_as_visible_columns(self):
        connector = _make_connector()
        data = [
            {
                "name": "A",
                "customFieldValues": [
                    {"field_name": "x_opencti_cf_note", "string_value": "n"}
                ],
            }
        ]
        out = connector.export_dict_list_to_csv(data, ["x_opencti_cf_note", "name"])
        rows = list(csv.reader(io.StringIO(out), delimiter=";"))
        assert rows == [["x_opencti_cf_note", "name"], ["n", "A"]]

    def test_all_columns_when_no_filter(self):
        connector = _make_connector()
        data = [{"name": "A", "entity_type": "Malware"}]
        headers = _csv_headers(connector.export_dict_list_to_csv(data))
        assert headers == ["entity_type", "name"]

    def test_filters_to_visible_columns(self):
        connector = _make_connector()
        data = [{"name": "A", "entity_type": "Malware", "created_at": "2026"}]
        out = connector.export_dict_list_to_csv(data, ["name", "entity_type"])
        assert _csv_headers(out) == ["name", "entity_type"]

    def test_relationship_alias_end_to_end(self):
        connector = _make_connector()
        data = [
            {
                "from": {"name": "Actor"},
                "to": {"observable_value": "1.2.3.4"},
                "relationship_type": "uses",
                "created_at": "2026-01-01",
            }
        ]
        out = connector.export_dict_list_to_csv(
            data, ["fromName", "toName", "relationship_type"]
        )
        rows = list(csv.reader(io.StringIO(out), delimiter=";"))
        # The requested presentation ids are kept as the output headers.
        assert rows[0] == ["fromName", "toName", "relationship_type"]
        # Nested dicts are rendered via their representative value.
        assert rows[1] == ["Actor", "1.2.3.4", "uses"]

    def test_from_name_and_type_export_distinct_values(self):
        # Regression for the reviewer feedback: selecting both fromName and
        # fromType must yield two columns - the endpoint's name and its entity
        # type - instead of collapsing into a single "from" column.
        connector = _make_connector()
        data = [
            {
                "from": {"name": "Emotet", "entity_type": "Malware"},
                "to": {
                    "observable_value": "1.2.3.4",
                    "entity_type": "IPv4-Addr",
                },
                "relationship_type": "uses",
            }
        ]
        out = connector.export_dict_list_to_csv(
            data, ["fromName", "fromType", "toName", "toType"]
        )
        rows = list(csv.reader(io.StringIO(out), delimiter=";"))
        assert rows[0] == ["fromName", "fromType", "toName", "toType"]
        assert rows[1] == ["Emotet", "Malware", "1.2.3.4", "IPv4-Addr"]

    def test_hashes_expansion_still_applies(self):
        connector = _make_connector()
        data = [
            {
                "observable_value": "x",
                "hashes": [{"algorithm": "MD5", "hash": "abc"}],
            }
        ]
        rows = list(
            csv.reader(
                io.StringIO(
                    connector.export_dict_list_to_csv(
                        data, ["observable_value", "hashes"]
                    )
                ),
                delimiter=";",
            )
        )
        headers = rows[0]
        assert "hashes" in headers
        assert "hashes_SHA-256" in headers
        # The MD5 expansion header must use the "hashes_" prefix so the
        # row-generation logic actually populates it (regression test).
        assert "hashes_MD5" in headers
        assert rows[1][headers.index("hashes_MD5")] == "abc"

    def test_external_references_export_their_url(self):
        connector = _make_connector()
        data = [
            {
                "name": "report",
                "externalReferences": [
                    {
                        "id": "ref-1",
                        "source_name": "blog",
                        "url": "https://example.com/a",
                        "external_id": None,
                    },
                    {
                        "id": "ref-2",
                        "source_name": "mitre-attack",
                        "url": None,
                        "external_id": "T1059",
                    },
                    {
                        "id": "ref-3",
                        "source_name": "internal",
                        "url": None,
                        "external_id": None,
                    },
                ],
            }
        ]
        rows = list(
            csv.reader(
                io.StringIO(connector.export_dict_list_to_csv(data)),
                delimiter=";",
            )
        )
        headers = rows[0]
        assert (
            rows[1][headers.index("externalReferences")]
            == "https://example.com/a,T1059,internal"
        )

    def test_workflow_status_exports_its_name(self):
        # GIVEN a case whose workflow status nests its name under `template`
        connector = _make_connector()
        data = [
            {
                "id": "case-1",
                "name": "Case 1",
                "status": {
                    "id": "status-1",
                    "template": {"name": "IN_PROGRESS", "color": "#000"},
                },
            }
        ]

        # WHEN exporting it to CSV
        rows = list(
            csv.reader(
                io.StringIO(connector.export_dict_list_to_csv(data)),
                delimiter=";",
            )
        )

        # THEN the status column holds the status name (#6128)
        headers = rows[0]
        assert rows[1][headers.index("status")] == "IN_PROGRESS"


class TestRenderValue:
    @pytest.mark.parametrize(
        "value, expected",
        [
            ("text", "text"),
            (3, "3"),
            (1.5, "1.5"),
            (["a", "b"], "a,b"),
            ([{"name": "n1"}, {"name": None}], "n1,"),
            ([{"definition": "TLP:RED"}, {"definition": None}], "TLP:RED,"),
            ([{"value": "v1"}, {"value": None}], "v1,"),
            ([{"observable_value": "1.2.3.4"}, {"observable_value": None}], "1.2.3.4,"),
            ([{"source_name": None}], ""),
            ([], ""),
            ([1, 2], ""),
            ({"name": "n"}, "n"),
            ({"value": "v"}, "v"),
            ({"observable_value": "o"}, "o"),
            # Workflow status: the name is nested under its template (#6128)
            ({"id": "s1", "template": {"name": "NEW", "color": "#fff"}}, "NEW"),
            ({"id": "s1", "template": {"name": None}}, ""),
            ({"id": "s1", "template": None}, ""),
            ({"other": "x"}, ""),
            (None, ""),
        ],
    )
    def test_render_value(self, value, expected):
        assert ExportFileCsv._render_value(value) == expected


class TestSanitizeCell:
    @pytest.mark.parametrize(
        "text, expected",
        [
            ("=cmd|' /C calc'!A0", "'=cmd|' /C calc'!A0"),
            ("+1+1", "'+1+1"),
            ("-1+1", "'-1+1"),
            ("@SUM(A1)", "'@SUM(A1)"),
            ('=HYPERLINK("http://x")', '\'=HYPERLINK("http://x")'),
            ("-inf", "'-inf"),
            ("+nan", "'+nan"),
            ("-1_0", "'-1_0"),
            ("-.", "'-."),
            ("+33 6 12", "'+33 6 12"),
        ],
    )
    def test_should_prefix_quote_when_cell_starts_with_a_special_character(
        self, text, expected
    ):
        assert ExportFileCsv._sanitize_cell(text) == expected

    @pytest.mark.parametrize(
        "text, expected",
        [("\t=1+1", "'=1+1"), ("\r\n@x", "'@x"), ("\n\n- item", "'- item")],
    )
    def test_should_drop_leading_control_chars_when_a_special_character_follows(
        self, text, expected
    ):
        assert ExportFileCsv._sanitize_cell(text) == expected

    @pytest.mark.parametrize(
        "text",
        [
            "-5",
            "+1.5",
            "-.5",
            "+.5",
            "-5.",
            "-1e5",
            "",
            "plain = text",
            "a\tb",
            "\thello",
            "\n\ntext",
        ],
    )
    def test_should_leave_cell_unchanged_when_it_is_safe(self, text):
        assert ExportFileCsv._sanitize_cell(text) == text

    @pytest.mark.parametrize("value, expected", [(5, "5"), (-3, "-3")])
    def test_should_coerce_non_string_input_when_given_a_number(self, value, expected):
        assert ExportFileCsv._sanitize_cell(value) == expected


class TestExportDictListToCsvSanitization:
    @staticmethod
    def _export_row(entity):
        out = _make_connector().export_dict_list_to_csv([entity])
        rows = list(csv.reader(io.StringIO(out), delimiter=";"))
        return dict(zip(rows[0], rows[1]))

    def test_should_neutralise_name_when_it_starts_with_a_special_character(self):
        assert self._export_row({"name": "=1+1"})["name"] == "'=1+1"

    def test_should_neutralise_joined_list_when_first_item_starts_with_a_special_character(
        self,
    ):
        row = self._export_row({"labels": ["=2+2", "ok"]})
        assert row["labels"] == "'=2+2,ok"

    def test_should_neutralise_external_reference_url_when_it_starts_with_a_special_character(
        self,
    ):
        row = self._export_row(
            {"externalReferences": [{"source_name": "s", "url": "@evil"}]}
        )
        assert row["externalReferences"] == "'@evil"

    def test_should_neutralise_expanded_hash_column_when_it_starts_with_a_special_character(
        self,
    ):
        row = self._export_row({"hashes": [{"algorithm": "MD5", "hash": "+x"}]})
        assert row["hashes_MD5"] == "'+x"


class TestExportDictListToCsvBom:

    def test_no_bom_when_attribute_missing(self):
        connector = _make_connector()
        data = [{"name": "A"}]
        out = connector.export_dict_list_to_csv(data)
        assert not out.startswith("\ufeff")

    def test_no_bom_when_disabled(self):
        connector = _make_connector(add_bom=False)
        data = [{"name": "A"}]
        out = connector.export_dict_list_to_csv(data)
        assert not out.startswith("\ufeff")

    def test_bom_prefix_when_enabled(self):
        connector = _make_connector(add_bom=True)
        data = [{"name": "A", "entity_type": "Malware"}]
        out = connector.export_dict_list_to_csv(data)

        assert out.startswith("\ufeff")
        stripped = out[len("\ufeff") :]
        assert _csv_headers(stripped) == ["entity_type", "name"]

    def test_bom_appears_only_once_at_the_start(self):
        connector = _make_connector(add_bom=True)
        data = [
            {"name": "A", "entity_type": "Malware"},
            {"name": "B", "entity_type": "Tool"},
        ]
        out = connector.export_dict_list_to_csv(data)

        assert out.count("\ufeff") == 1
        assert out.startswith("\ufeff")


class TestExportListVisibleColumns:
    def test_export_list_reads_visible_columns(self):
        connector = _make_connector()
        data = {
            "file_name": "export.csv",
            "export_type": "simple",
            "file_markings": [],
            "entity_id": "id-1",
            "entity_type": "Stix-Domain-Object",
            "list_params": {"visible_columns": ["name"]},
        }
        entities_list = [{"name": "A", "entity_type": "Malware"}]

        connector._export_list(data, entities_list, "filters")

        push = connector.helper.api.stix_domain_object.push_list_export
        push.assert_called_once()
        # csv_data is the 5th positional arg (entity_id, entity_type, file_name,
        # file_markings, csv_data, list_filters).
        csv_data = push.call_args.args[4]
        assert _csv_headers(csv_data) == ["name"]

    def test_export_list_without_visible_columns_exports_all(self):
        connector = _make_connector()
        data = {
            "file_name": "export.csv",
            "export_type": "simple",
            "file_markings": [],
            "entity_id": "id-1",
            "entity_type": "Stix-Domain-Object",
            "list_params": {},
        }
        entities_list = [{"name": "A", "entity_type": "Malware"}]

        connector._export_list(data, entities_list, "filters")

        csv_data = (
            connector.helper.api.stix_domain_object.push_list_export.call_args.args[4]
        )
        assert _csv_headers(csv_data) == ["entity_type", "name"]


if __name__ == "__main__":
    raise SystemExit(pytest.main([__file__, "-q"]))
