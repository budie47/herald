"""Reads CSV and Excel files into rows of {field: text}.

Every source (CMDB, Salus, Qualys) describes its columns as field -> accepted header names. Headers are matched
ignoring capitals, spaces, underscores and punctuation, and the header row may be anywhere in the first 50 rows (a
Qualys export has a few report lines above it). Every value comes back as stripped text, so a number or date reads
the same whether it came from CSV or from an Excel cell.
"""

import codecs
import csv
import io
import re
from contextlib import contextmanager
from dataclasses import dataclass, field
from datetime import date, datetime, time
from pathlib import Path

HEADER_SCAN_ROWS = 50
EXCEL_SUFFIXES = {".xlsx", ".xlsm"}
CSV_SUFFIXES = {".csv", ".txt"}
ALLOWED_SUFFIXES = EXCEL_SUFFIXES | CSV_SUFFIXES


class FileProblem(Exception):
    """The file can't be used at all. The message is shown to the person who uploaded it."""


def normalize_header(value):
    return re.sub(r"[^a-z0-9]", "", str(value or "").lower())


def to_text(value):
    if value is None:
        return ""
    if isinstance(value, bool):
        return "TRUE" if value else "FALSE"
    if isinstance(value, float) and value.is_integer():
        return str(int(value))
    if isinstance(value, datetime):
        return value.isoformat(sep=" ")
    if isinstance(value, (date, time)):
        return value.isoformat()
    return str(value).strip()


@dataclass
class Columns:
    """field name -> accepted headers, and which fields must be present."""

    aliases: dict[str, list[str]]
    required: list[str]
    normalized: dict[str, set[str]] = field(init=False)

    def __post_init__(self):
        self.normalized = {f: {normalize_header(a) for a in names} for f, names in self.aliases.items()}

    def locate(self, header_cells):
        """Map each known field to its column index, or None if a required field is missing."""
        found = {}
        for index, cell in enumerate(header_cells):
            key = normalize_header(cell)
            if not key:
                continue
            for name, accepted in self.normalized.items():
                if key in accepted and name not in found:
                    found[name] = index
        if all(name in found for name in self.required):
            return found
        return None


@dataclass
class Table:
    header_row: int
    headers: list[str]
    positions: dict[str, int]
    _rows: object

    def rows(self):
        """Yield (row number in the file, {field: text}, {header: text} for every non-empty cell)."""
        for number, cells in self._rows:
            texts = [to_text(c) for c in cells]
            if not any(texts):
                continue
            mapped = {name: (texts[i] if i < len(texts) else "") for name, i in self.positions.items()}
            raw = {h: texts[i] for i, h in enumerate(self.headers) if h and i < len(texts) and texts[i]}
            yield number, mapped, raw


NOT_TEXT = "The file isn't readable text. Save it as CSV (UTF-8) or Excel."


def _decode(data):
    """The text of a CSV file: UTF-16 if it starts with a UTF-16 byte order mark (Excel's "Unicode text"), else
    UTF-8, else Windows-1252."""
    if data.startswith((codecs.BOM_UTF16_LE, codecs.BOM_UTF16_BE)):
        encodings = ("utf-16",)
    else:
        encodings = ("utf-8-sig", "cp1252")
    for encoding in encodings:
        try:
            text = data.decode(encoding)
            break
        except UnicodeDecodeError:
            continue
    else:
        raise FileProblem(NOT_TEXT)
    # A NUL character is never in a real CSV, and PostgreSQL can't store one. Most often the file is UTF-16 without
    # a byte order mark, read as single bytes.
    if "\x00" in text:
        raise FileProblem(NOT_TEXT)
    return text


def _csv_rows(path):
    text = _decode(Path(path).read_bytes())
    # Only the delimiter is guessed. Quoting stays standard (Excel's): the sniffer's quoting guesses go wrong on
    # long descriptions that contain quotes, which shifts every later cell of the row.
    try:
        delimiter = csv.Sniffer().sniff(text[:20000], delimiters=",;\t").delimiter
    except csv.Error:
        delimiter = ","
    reader = csv.reader(io.StringIO(text, newline=""), delimiter=delimiter)
    yield from enumerate(reader, start=1)


def _excel_rows(path):
    import openpyxl

    try:
        workbook = openpyxl.load_workbook(path, read_only=True, data_only=True)
    except Exception as exc:
        raise FileProblem("Excel couldn't open this file. Is it a real .xlsx or .xlsm workbook?") from exc
    try:
        sheet = workbook.worksheets[0]
        yield from enumerate(sheet.iter_rows(values_only=True), start=1)
    finally:
        workbook.close()


@contextmanager
def open_table(path, columns: Columns, original_name=None):
    suffix = Path(original_name or path).suffix.lower()
    if suffix in EXCEL_SUFFIXES:
        rows = _excel_rows(path)
    elif suffix in CSV_SUFFIXES:
        rows = _csv_rows(path)
    else:
        raise FileProblem("Upload a CSV, .xlsx or .xlsm file.")
    try:
        for number, cells in rows:
            positions = columns.locate(cells)
            if positions is not None:
                headers = [to_text(c) for c in cells]
                yield Table(header_row=number, headers=headers, positions=positions, _rows=rows)
                return
            if number >= HEADER_SCAN_ROWS:
                break
        wanted = ", ".join(columns.aliases[name][0] for name in columns.required)
        raise FileProblem(
            f"No header row with the required columns ({wanted}) in the first {HEADER_SCAN_ROWS} rows."
        )
    finally:
        close = getattr(rows, "close", None)
        if close:
            close()
