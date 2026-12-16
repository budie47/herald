from datetime import datetime

import pytest

from apps.ingest.reader import Columns, FileProblem, open_table

from .factories import csv_upload, xlsx_upload

COLUMNS = Columns(
    aliases={"name": ["name", "Asset Name"], "app_id": ["u_id", "App ID"], "count": ["Count"]},
    required=["name"],
)


def save(upload, tmp_path):
    path = tmp_path / upload.name
    path.write_bytes(upload.read())
    return path


def rows_of(path):
    with open_table(path, COLUMNS) as table:
        return table.header_row, list(table.rows())


def test_excel_header_below_report_lines_and_values_as_text(tmp_path):
    upload = xlsx_upload(
        [
            {"Asset Name": "srv-1", "App ID": "APP-1", "Count": 3.0, "When": datetime(2026, 12, 1, 8, 30)},
            {},
            {"Asset Name": "srv-2", "Count": 2.5},
        ],
        headers=["Asset Name", "App ID", "Count", "When"],
        preamble=[("Asset Vuln Datalist Report", "16 Dec 2026"), ("Example Ltd",), ("Analyst",)],
    )
    header_row, rows = rows_of(save(upload, tmp_path))
    assert header_row == 4
    assert [number for number, _, _ in rows] == [5, 7]  # the empty row 6 is skipped
    _, mapped, raw = rows[0]
    assert mapped == {"name": "srv-1", "app_id": "APP-1", "count": "3"}
    assert raw["When"] == "2026-12-01 08:30:00"
    assert rows[1][1]["count"] == "2.5"


@pytest.mark.parametrize("delimiter,encoding", [(",", "utf-8-sig"), (";", "utf-8"), ("\t", "cp1252")])
def test_csv_delimiters_and_encodings(tmp_path, delimiter, encoding):
    upload = csv_upload(
        [{"NAME": "café-srv", "U_ID": "APP-1"}],
        headers=["NAME", "U_ID"],
        delimiter=delimiter,
        encoding=encoding,
    )
    _, rows = rows_of(save(upload, tmp_path))
    assert rows[0][1]["name"] == "café-srv"
    assert rows[0][1]["app_id"] == "APP-1"


def test_missing_required_column_is_explained(tmp_path):
    upload = csv_upload([{"host": "x"}], headers=["host"])
    with pytest.raises(FileProblem, match="required columns \\(name\\)"):
        rows_of(save(upload, tmp_path))


def test_other_file_types_are_refused(tmp_path):
    path = tmp_path / "report.pdf"
    path.write_bytes(b"%PDF")
    with pytest.raises(FileProblem, match="CSV, .xlsx or .xlsm"):
        rows_of(path)


def test_broken_excel_is_explained(tmp_path):
    path = tmp_path / "broken.xlsx"
    path.write_bytes(b"not a zip")
    with pytest.raises(FileProblem, match="Excel couldn't open"):
        rows_of(path)


def test_csv_quotes_inside_long_cells_keep_columns_in_place(tmp_path):
    """Regression: the sniffer used to guess the quoting wrong and shift the row's cells."""
    text = (
        "Name,Description,App ID\n"
        'srv-1,"He said ""fix it"", then:\n  - step one, ""quoted""\n  - step two",APP-1\n'
        "srv-2,plain,APP-2\n"
    )
    path = tmp_path / "quoted.csv"
    path.write_text(text, encoding="utf-8")
    _, rows = rows_of(path)
    assert [r[1]["app_id"] for r in rows] == ["APP-1", "APP-2"]
