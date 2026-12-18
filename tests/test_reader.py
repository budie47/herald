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


@pytest.mark.parametrize("encoding", ["utf-16", "utf-16-be"])
def test_utf16_csv_with_a_byte_order_mark_is_read(tmp_path, encoding):
    path = tmp_path / "list.csv"
    bom = "\ufeff" if encoding == "utf-16-be" else ""  # Python's "utf-16" writes its own
    path.write_bytes((bom + "Asset Name,App ID\r\nsrv-1,APP-1\r\n").encode(encoding))
    assert rows_of(path)[1][0][1] == {"name": "srv-1", "app_id": "APP-1"}


@pytest.mark.parametrize(
    "data",
    ["Asset Name\r\nsrv-1\r\n".encode("utf-16-le"), b"Asset Name\r\nsrv\x00-1\r\n"],
    ids=["no-bom", "nul"],
)
def test_text_with_nul_characters_is_refused(tmp_path, data):
    # PostgreSQL can't store a NUL; reading one used to crash the import with a database error.
    path = tmp_path / "list.csv"
    path.write_bytes(data)
    with pytest.raises(FileProblem, match="isn't readable text"):
        rows_of(path)


def test_email_lists_from_files_drop_addresses_too_long_to_store():
    from apps.ingest.values import split_emails

    long_email = "a" * 60 + "@" + ".".join(["b" * 50] * 4) + ".com"
    assert split_emails(f"ok@example.com; {long_email}") == ["ok@example.com"]
