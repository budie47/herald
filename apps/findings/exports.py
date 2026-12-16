"""The CSV columns of cloud and server findings, shared by the downloads and the files attached to emails."""

from . import policy
from .models import DetectionType, FindingStatus, Severity

CLOUD_COLUMNS = [
    ("Alert ID", "alert_id"),
    ("Status", "status"),
    ("Severity", "severity"),
    ("CVE", "vulnerability__key"),
    ("App ID", "application__app_id"),
    ("App ID from", "app_source"),
    ("Salus App ID", "salus_app_id"),
    ("Provider", "account__provider"),
    ("Account ID", "account__account_id"),
    ("Account name", "account__name"),
    ("Asset type", "asset_type"),
    ("Asset ID", "asset_id"),
    ("Environment", "environment"),
    ("Cluster", "cluster"),
    ("Instance", "instance"),
    ("Repository", "repository"),
    ("Registry", "registry"),
    ("Image", "image"),
    ("Package", "package"),
    ("Current version", "current_version"),
    ("Recommended version", "fixed_version"),
    ("Package path", "package_path"),
    ("OS", "os"),
    ("OS version", "os_version"),
    ("OS end of life", "os_end_of_life"),
    ("First seen", "first_seen"),
    ("Last seen", "last_seen"),
    ("SLO date", "slo_date"),
    ("Remediated on", "remediated_on"),
    ("CVE link", "vulnerability__link"),
    ("Handled by", "resolver_team__name"),
    ("Not counted", "disposition__kind"),
    ("False positive / risk request", "disposition_id"),
]

SERVER_COLUMNS = [
    ("QID", "vulnerability__key"),
    ("Title", "vulnerability__title"),
    ("Status", "status"),
    ("Qualys status", "qualys_status"),
    ("Severity", "severity"),
    ("Type", "detection_type"),
    ("App ID", "host__server__application__app_id"),
    ("CMDB server", "host__server__name"),
    ("Qualys host", "host__name"),
    ("Qualys asset ID", "host__qualys_id"),
    ("IPv4", "host__ipv4"),
    ("Operating system", "host__os"),
    ("Ports", "ports"),
    ("QDS", "qds"),
    ("TruRisk", "trurisk"),
    ("CISA KEV", "vulnerability__kev"),
    ("Patchable", "vulnerability__patchable"),
    ("Category", "vulnerability__category"),
    ("First detected", "first_seen"),
    ("Last detected", "last_seen"),
    ("Remediated on", "remediated_on"),
    ("SLO due", "slo_due"),
    ("Solution", "vulnerability__solution"),
    ("Results", "results"),
    ("Handled by", "resolver_team__name"),
    ("Not counted", "disposition__kind"),
    ("False positive / risk request", "disposition_id"),
]

CLOUD_ORDER = ("-severity", "slo_date", "id")
SERVER_ORDER = ("-severity", "-qds", "id")

_SEVERITY = dict(Severity.choices)
_STATUS = dict(FindingStatus.choices)
_TYPES = dict(DetectionType.choices)
_YES_NO = {True: "Yes", False: "No"}
_KINDS = {"false_positive": "False positive", "risk_accepted": "Risk accepted"}


def _tail(values):
    """The last three columns: Handled by (blank: the application team), Not counted and its request."""
    values[-3] = values[-3] or ""
    values[-2] = _KINDS.get(values[-2], "")
    values[-1] = values[-1] or ""


def cloud_rows(qs):
    """(header, rows) for a CloudFinding queryset; rows are read in chunks so millions stay in little memory."""
    columns = [f for _, f in CLOUD_COLUMNS]

    def rows():
        for values in qs.order_by(*CLOUD_ORDER).values_list(*columns).iterator(chunk_size=2000):
            values = list(values)
            values[1] = _STATUS.get(values[1], values[1])
            values[2] = _SEVERITY.get(values[2], values[2])
            _tail(values)
            yield values

    return [h for h, _ in CLOUD_COLUMNS], rows()


def server_rows(qs):
    columns = [f for _, f in SERVER_COLUMNS]
    qs = policy.with_server_due(qs)

    def rows():
        for values in qs.order_by(*SERVER_ORDER).values_list(*columns).iterator(chunk_size=2000):
            values = list(values)
            values[2] = _STATUS.get(values[2], values[2])
            values[4] = _SEVERITY.get(values[4], values[4])
            values[5] = _TYPES.get(values[5], values[5])
            for i in (15, 16):
                values[i] = _YES_NO.get(values[i], "")
            _tail(values)
            yield values

    return [h for h, _ in SERVER_COLUMNS], rows()
