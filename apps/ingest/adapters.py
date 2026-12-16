"""Each source (CMDB now; Salus and Qualys next) plugs into the import pipeline with an adapter."""

from django.utils.module_loading import import_string

from .reader import Columns

REGISTRY = {
    "cmdb": "apps.inventory.cmdb.CmdbAdapter",
}


class Adapter:
    kind: str
    columns: Columns
    # Template that shows this source's staged rows in the preview.
    rows_template: str

    def stage(self, run, table):
        """Read every row into StagedRows. Return the summary shown on the preview."""
        raise NotImplementedError

    def apply(self, run):
        """Make the staged changes live. Runs inside a transaction. Return an updated summary."""
        raise NotImplementedError


def get_adapter(kind):
    return import_string(REGISTRY[kind])()
