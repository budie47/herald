from datetime import UTC, datetime

import pytest

from apps.core.models import AuditEvent
from apps.findings.models import FindingStatus, MatchMethod, QualysHost, ServerFinding, Vulnerability
from apps.findings.services import match_host
from apps.ingest.models import ImportStatus, RowAction

from .factories import (
    apply,
    cmdb_row,
    import_cmdb,
    import_qualys,
    make_app,
    make_server,
    qualys_row,
    qualys_upload,
    read,
)

pytestmark = pytest.mark.django_db

LATER = "Dec 20, 2026 10:00 AM"


def find(asset_id, qid):
    return ServerFinding.objects.select_related("host__server", "vulnerability").get(
        host__qualys_id=asset_id, vulnerability__key=f"QID-{qid}"
    )


@pytest.fixture
def servers():
    app = make_app("APP-1")
    return {
        "by_name": make_server("web01", app, ip_addresses=["192.0.2.50"]),
        "by_ip": make_server("DEMO-HOST-0001", app, ip_addresses=["192.0.2.10"]),
        "twin_a": make_server("twin-a", ip_addresses=["192.0.2.44"]),
        "twin_b": make_server("twin-b", ip_addresses=["192.0.2.44"]),
    }


def test_first_import_matches_hosts_and_combines_ports(administrator, servers):
    rows = [
        qualys_row("1", 100, Asset_Name="WEB01.corp.example.com", Asset_IPV4="198.51.100.1"),
        qualys_row("2", 200, Asset_Name="DEMO-SERVER-001", Port="443", Protocol="TCP"),
        qualys_row(
            "2",
            200,
            Asset_Name="DEMO-SERVER-001",
            Port="3389",
            Protocol="TCP",
            Last_Detected="Dec 16, 2026 01:00 PM",
            QDS="70",
        ),
        qualys_row("3", 300, Asset_Name="mystery", Asset_IPV4="192.0.2.44"),
    ]
    run = read(qualys_upload(rows), administrator, kind="qualys")
    assert run.status == ImportStatus.PREVIEW, run.error
    assert run.header_row == 4
    s = run.summary
    assert (s["new"], s["hosts"], s["matched_by_name"], s["matched_by_ip"], s["unmatched"]) == (3, 3, 1, 1, 1)
    assert s["ports_combined"] == 1
    assert s["unmatched_hosts"][0]["note"] == "IP 192.0.2.44 belongs to 2 CMDB servers (twin-a, twin-b)."
    assert not ServerFinding.objects.exists()

    apply(run, administrator)
    assert find("1", 100).host.server == servers["by_name"]
    assert find("1", 100).host.match_method == MatchMethod.NAME
    combined = find("2", 200)
    assert combined.host.server == servers["by_ip"] and combined.host.match_method == MatchMethod.IP
    assert combined.ports == "443/TCP, 3389/TCP"
    assert combined.qds == 70  # the most recent row's values
    assert combined.last_seen == datetime(2026, 12, 16, 5, 0, tzinfo=UTC)  # 1 PM in Kuala Lumpur
    unmatched = QualysHost.objects.get(qualys_id="3")
    assert unmatched.server is None and "2 CMDB servers" in unmatched.match_note


def test_vulnerability_details_are_kept(administrator):
    import_qualys(
        [
            qualys_row(
                "1",
                100,
                RTI="Easy Exploit,Cisa Known Exploited Vulns",
                Vuln_Patchable="No",
                MITRE_ATT_CK_TACTIC_ID="TA0004",
            )
        ],
        administrator,
    )
    v = Vulnerability.objects.get(key="QID-100")
    assert (v.title, v.description, v.solution, v.category) == (
        "Vulnerability 100",
        "Bad things.",
        "Patch it.",
        "Windows",
    )
    assert v.kev is True and v.patchable is False
    assert v.published_on.isoformat() == "2003-01-30"


def test_qualys_fixed_status_remediates(administrator):
    import_qualys([qualys_row("1", 100), qualys_row("1", 101)], administrator)
    run = read(
        qualys_upload(
            [
                qualys_row("1", 100, Status="FIXED", Last_Fixed=LATER),
                qualys_row("1", 101, Last_Detected=LATER),
                qualys_row("1", 102, Status="FIXED", Last_Fixed=LATER),  # Herald never had it
            ]
        ),
        administrator,
        kind="qualys",
    )
    assert (run.summary["remediated"], run.summary["unchanged"], run.summary["skipped"]) == (1, 1, 1)
    apply(run, administrator)
    f = find("1", 100)
    assert f.status == FindingStatus.REMEDIATED and f.qualys_status == "FIXED"
    assert f.remediated_on == datetime(2026, 12, 20, 2, 0, tzinfo=UTC)
    assert not ServerFinding.objects.filter(vulnerability__key="QID-102").exists()


def test_rescanned_host_without_a_qid_closes_it_within_what_the_file_covers(administrator):
    import_qualys(
        [
            qualys_row("1", 100),
            qualys_row("1", 101),
            qualys_row("1", 102, Severity="5"),  # a severity the next file doesn't have
            qualys_row("1", 103, Type_Detected="Potential"),  # a type the next file doesn't have
            qualys_row("2", 200),  # another host, not in the next file
        ],
        administrator,
    )
    run = read(qualys_upload([qualys_row("1", 100, Last_Detected=LATER)]), administrator, kind="qualys")
    s = run.summary
    assert (s["remediated"], s["held_by_severity"], s["held_by_type"]) == (1, 1, 1)
    apply(run, administrator)
    assert find("1", 101).status == FindingStatus.REMEDIATED
    assert find("1", 102).status == find("1", 103).status == find("2", 200).status == FindingStatus.OPEN


def test_reopened_and_older_rows(administrator):
    import_qualys([qualys_row("1", 100), qualys_row("1", 101)], administrator)
    import_qualys(
        [qualys_row("1", 100, Status="FIXED", Last_Fixed=LATER), qualys_row("1", 101, Last_Detected=LATER)],
        administrator,
    )
    run = read(
        qualys_upload(
            [
                qualys_row(
                    "1",
                    100,
                    Status="REOPENED",
                    Last_Detected="Dec 22, 2026 09:00 AM",
                    Last_Reopened="Dec 22, 2026 09:00 AM",
                ),
                qualys_row("1", 101, Last_Detected="Dec 10, 2026 09:00 AM", Severity="2"),
            ]
        ),
        administrator,
        kind="qualys",
    )
    assert (run.summary["reopened"], run.summary["skipped"]) == (1, 1)
    apply(run, administrator)
    f = find("1", 100)
    assert f.status == FindingStatus.OPEN and f.remediated_on is None
    assert f.reopened_on == datetime(2026, 12, 22, 1, 0, tzinfo=UTC)
    assert find("1", 101).severity == 4


def test_rejected_rows_never_close_anything(administrator):
    import_qualys(
        [qualys_row("1", 100), qualys_row("1", 101), qualys_row("2", 200), qualys_row("2", 201)],
        administrator,
    )
    run = read(
        qualys_upload(
            [
                qualys_row("1", 100, Last_Detected=LATER),
                qualys_row("1", 101, Last_Detected=LATER, Severity="9"),  # rejected; its QID stays open
                qualys_row("2", 200, Last_Detected=LATER),
                qualys_row(
                    "2", "abc", Last_Detected=LATER
                ),  # rejected without a QID: nothing on host 2 closes
            ]
        ),
        administrator,
        kind="qualys",
    )
    s = run.summary
    assert (s["rejected"], s["remediated"], s["held_by_rejected_row"]) == (2, 0, 1)
    reasons = set(run.rows.filter(action=RowAction.REJECTED).values_list("reason", flat=True))
    assert reasons == {"Severity '9' isn't 1 to 5.", "QID 'abc' isn't a number."}


def test_manual_match_is_kept_and_can_be_undone(administrator, servers):
    import_qualys([qualys_row("3", 300, Asset_Name="mystery", Asset_IPV4="192.0.2.44")], administrator)
    host = QualysHost.objects.get()
    match_host(actor=administrator, host=host, server_name="TWIN-A")
    host.refresh_from_db()
    assert host.server == servers["twin_a"] and host.match_method == MatchMethod.MANUAL
    assert AuditEvent.objects.get(action="qualys_host.matched").details["server"] == [None, "twin-a"]

    import_qualys(
        [qualys_row("3", 300, Asset_Name="mystery", Asset_IPV4="192.0.2.44", Last_Detected=LATER)],
        administrator,
    )
    host.refresh_from_db()
    assert host.server == servers["twin_a"]

    match_host(actor=administrator, host=host, server_name="")
    host.refresh_from_db()
    assert host.server is None and host.match_method == MatchMethod.NONE


def test_cmdb_import_matches_waiting_hosts(administrator):
    import_qualys([qualys_row("1", 100, Asset_Name="NEWBOX", Asset_IPV4="203.0.113.9")], administrator)
    assert QualysHost.objects.get().server is None
    run = import_cmdb([cmdb_row("newbox", "APP-9", ip_address="203.0.113.9")], administrator)
    assert run.summary["qualys_hosts_rematched"] == 1
    host = QualysHost.objects.select_related("server__application").get()
    assert host.server.name == "newbox" and host.server.application.app_id == "APP-9"


def test_unchanged_file_changes_nothing(administrator):
    rows = [qualys_row("1", 100), qualys_row("1", 101, Port="22", Protocol="TCP")]
    import_qualys(rows, administrator)
    run = read(qualys_upload(rows), administrator, kind="qualys")
    assert run.summary["unchanged"] == 2 and run.summary["new"] == 0 and run.summary["remediated"] == 0


# Real exports and CMDBs hold values the database columns can't take as they are. Apply must not fail on them.


def test_many_ports_on_one_finding_apply(administrator):
    rows = [qualys_row("1", 100, Port=str(port), Protocol="TCP") for port in range(10000, 10100)]
    run = apply(read(qualys_upload(rows), administrator, kind="qualys"), administrator)
    assert run.status == ImportStatus.APPLIED, run.error
    ports = find("1", 100).ports
    assert ports.startswith("10000/TCP, 10001/TCP") and ports.endswith("10099/TCP")


def test_ip_shared_by_many_cmdb_servers_apply(administrator):
    for n in range(40):
        make_server(f"shared-virtual-ip-member-{n:02}", ip_addresses=["192.0.2.99"])
    rows = [qualys_row("1", 100, Asset_Name="unknown-box", Asset_IPV4="192.0.2.99")]
    run = read(qualys_upload(rows), administrator, kind="qualys")
    note = run.summary["unmatched_hosts"][0]["note"]
    assert note.startswith("IP 192.0.2.99 belongs to 40 CMDB servers (") and len(note) <= 255
    run = apply(run, administrator)
    assert run.status == ImportStatus.APPLIED, run.error
    host = QualysHost.objects.get()
    assert host.server is None and host.match_note == note


def test_overlong_asset_id_is_rejected_not_fatal(administrator):
    rows = [qualys_row("9" * 60, 100), qualys_row("1", 100)]
    run = read(qualys_upload(rows), administrator, kind="qualys")
    assert run.summary["rejected"] == 1 and run.summary["new"] == 1
    assert "longer than 50" in run.rows.get(action=RowAction.REJECTED).reason
    run = apply(run, administrator)
    assert run.status == ImportStatus.APPLIED, run.error
    assert list(QualysHost.objects.values_list("qualys_id", flat=True)) == ["1"]


def test_long_name_shared_by_cmdb_servers_apply(administrator):
    long_name = "a" * 240
    make_server(long_name)
    make_server(f"{long_name}.corp")
    run = apply(import_qualys_run([qualys_row("1", 100, Asset_Name=long_name)], administrator), administrator)
    assert run.status == ImportStatus.APPLIED, run.error
    note = QualysHost.objects.get().match_note
    assert note.startswith("2 CMDB servers are called aaa") and len(note) == 255 and note.endswith("…")


def import_qualys_run(rows, user):
    return read(qualys_upload(rows), user, kind="qualys")
