"""Main pages: dashboard, lists, teams, false positives, notifications, imports, settings."""

from common import cloud_tabs, d, note, pagination, server_tabs, sev, sev_counts, sevbar, stat
from pages_detail import bulk_bar, cloud_table


def page_head(title, sub="", actions=""):
    sub_html = f'<div class="page-sub">{sub}</div>' if sub else ""
    return f'<div class="page-head"><div><h1 class="page-title">{title}</h1>{sub_html}</div><div class="page-actions">{actions}</div></div>'


# --- Dashboard ------------------------------------------------------------------------------------------------------

def dashboard():
    sev_rows = [("Critical", 44), ("High", 76), ("Medium", 117), ("Low", 74), ("Info", 0)]
    bars = "".join(f'<a class="sev-bar-row" href="cloud-findings.html"><span>{s}</span><span class="sev-bar-track"><span class="sev-bar-fill sev-{s.lower()}" data-width="{n * 100 / 117:.0f}"></span></span><span class="sev-bar-value">{n}</span></a>' for s, n in sev_rows)
    weeks = [("21 Sep", 0, 0), ("28 Sep", 0, 0), ("5 Oct", 0, 0), ("12 Oct", 0, 0), ("19 Oct", 4, 0), ("26 Oct", 27, 0), ("2 Nov", 0, 0),
             ("9 Nov", 0, 0), ("16 Nov", 0, 0), ("23 Nov", 0, 0), ("30 Nov", 39, 50), ("7 Dec", 3, 0), ("14 Dec", 4, 2)]
    w, h, top, base = 660, 220, 12, 190
    step = (w - 40) / len(weeks)
    scale = (base - top) / 50
    parts = [f'<line class="viz-grid" x1="34" x2="{w}" y1="{base - v * scale:.0f}" y2="{base - v * scale:.0f}"/><text class="viz-tick" x="28" y="{base - v * scale + 4:.0f}" text-anchor="end">{v}</text>' for v in (0, 25, 50)]
    for i, (lab, f, r) in enumerate(weeks):
        x = 40 + i * step
        if f:
            parts.append(f'<rect class="viz-1" x="{x + 4:.0f}" y="{base - f * scale:.0f}" width="{step / 2 - 6:.0f}" height="{f * scale:.0f}" rx="2"><title>{lab}: {f} found</title></rect>')
        if r:
            parts.append(f'<rect class="viz-2" x="{x + step / 2:.0f}" y="{base - r * scale:.0f}" width="{step / 2 - 6:.0f}" height="{r * scale:.0f}" rx="2"><title>{lab}: {r} remediated</title></rect>')
        if i % 2 == 0:
            parts.append(f'<text class="viz-tick" x="{x + step / 2:.0f}" y="{base + 18}" text-anchor="middle">{lab}</text>')
    chart = f'<svg class="viz-chart" viewBox="0 0 {w} {h}" role="img" aria-label="Found and remediated per week">{"".join(parts)}</svg>'
    top_apps = [("APP-1002", "Customer Portal", 63, 12, 12, 23, 16, 34, 13), ("APP-1001", "Payments", 79, 8, 18, 36, 17, 53, 15),
                ("APP-1004", "—", 33, 4, 10, 12, 7, 22, 0), ("APP10001", "Sample Document Portal", 8, 0, 8, 0, 0, 0, 0),
                ("APP-1003", "Data Platform", 13, 0, 5, 2, 6, 8, 0), ("APP10002", "Sample Network Security", 1, 0, 1, 0, 0, 0, 0)]
    rows = "".join(f'''<tr><td data-label="App ID"><a class="row-link" href="app-detail.html">{a}</a><div class="cell-sub">{n}</div></td>
<td data-label="Open by severity"><div class="mini-sev">{sevbar([("Critical", c), ("High", hi), ("Medium", m), ("Low", lo)], "sevbar-sm")}<strong>{o}</strong></div></td>
<td data-label="Critical" class="num">{c or "—"}</td><td data-label="High" class="num">{hi or "—"}</td><td data-label="Medium" class="num">{m or "—"}</td><td data-label="Low" class="num">{lo or "—"}</td>
<td data-label="Past SLO" class="num{" text-overdue" if p else ""}">{p or "—"}</td><td data-label="Not seen" class="num">{ns or "—"}</td></tr>''' for a, n, o, c, hi, m, lo, p, ns in top_apps)
    return f'''
{page_head("Dashboard", '<span>Counted 16 Dec 2026 23:23</span><button class="btn btn-link btn-sm p-0" type="button"><i class="bi bi-arrow-clockwise me-1"></i>Recount</button>',
           '<div class="seg-switch" role="group" aria-label="Findings source"><a class="active" href="#" aria-current="page"><i class="bi bi-cloud me-1"></i>Cloud</a><a href="#"><i class="bi bi-hdd-rack me-1"></i>Servers</a></div>')}
<div class="stat-strip">
  {stat("Open findings", 311, "in 6 applications", href="cloud-findings.html")}
  {stat("Critical or High", 120, "39% of open", "bad", href="cloud-findings.html")}
  {stat("Past SLO", 186, "Salus SLO date passed", "bad", href="cloud-findings.html")}
  {stat("Reaching nobody", 114, "open, without an App ID", "warn", href="cloud-accounts.html")}
  {stat("Not seen", 63, "not reported in 90+ days", href="cloud-findings.html")}
  {stat("Remediated", 57, "in the last 30 days", "good", href="cloud-findings.html")}
</div>
{note("Same content as today's dashboard. Tiles keep the old app's big numbers and colour only when the number is bad or good. Severity bars use severity colours. “Reaching nobody” moves up into the tiles because it is the number an Administrator acts on.")}
<div class="row g-3 mb-3">
  <div class="col-xl-5">
    <div class="card h-100"><div class="card-header"><h2 class="card-title-sm">Open findings by severity</h2></div>
      <div class="card-body"><div class="sev-bars">{bars}</div>
        <div class="callout callout-warn mt-3"><div class="callout-title">114 open findings reach nobody</div>They have no App ID, and neither does their cloud account. 42 are Critical or High. <a href="cloud-accounts.html">13 accounts need an App ID</a></div></div></div>
  </div>
  <div class="col-xl-7">
    <div class="card h-100"><div class="card-header d-flex justify-content-between align-items-center"><h2 class="card-title-sm">Found and remediated per week</h2>
      <div class="viz-legend"><span><span class="viz-key k1"></span>Found</span><span><span class="viz-key k2"></span>Remediated</span></div></div>
      <div class="card-body">{chart}<details class="small mt-2"><summary>Show as a table</summary><p class="mb-0 mt-2 text-body-secondary">The same table as today.</p></details></div></div>
  </div>
</div>
<div class="row g-3">
  <div class="col-xl-8">
    <div class="card"><div class="card-header d-flex justify-content-between"><h2 class="card-title-sm">Top applications · by Critical, then High</h2><a class="card-link-sm" href="applications.html">All applications</a></div>
      <div class="table-responsive"><table class="table h-table table-hover table-stack"><thead><tr><th>Application</th><th>Open</th><th class="num">Critical</th><th class="num">High</th><th class="num">Medium</th><th class="num">Low</th><th class="num">Past SLO</th><th class="num">Not seen</th></tr></thead><tbody>{rows}</tbody></table></div></div>
  </div>
  <div class="col-xl-4">
    <div class="card"><div class="card-header d-flex justify-content-between"><h2 class="card-title-sm">Follow-ups with application teams</h2><a class="card-link-sm" href="notifications.html">All</a></div>
      <div class="card-body"><div class="row g-2 text-center">
        <div class="col-6"><div class="stat is-warn">1</div><div class="stat-note">Waiting for the team</div></div>
        <div class="col-6"><div class="stat">0</div><div class="stat-note">Overdue (7+ days)</div></div>
        <div class="col-6"><div class="stat">0</div><div class="stat-note">Responded</div></div>
        <div class="col-6"><div class="stat">0</div><div class="stat-note">Escalated</div></div></div></div></div>
  </div>
</div>'''


# --- Applications ---------------------------------------------------------------------------------------------------

def applications():
    apps = [("APP-1001", "Payments", 79, (8, 18, 36, 17), 53, True, True, 1, 0, 0, "Salus"),
            ("APP-1002", "Customer Portal", 63, (12, 12, 23, 16), 34, False, False, 0, 0, 0, "Salus"),
            ("APP-1003", "Data Platform", 13, (0, 5, 2, 6), 8, False, False, 0, 0, 0, "Salus"),
            ("APP-1004", "", 33, (4, 10, 12, 7), 22, False, False, 0, 0, 0, "Salus"),
            ("APP-DEMO-0001", "", 10, (0, 4, 3, 3), 2, True, True, 1, 17, 0, "CMDB"),
            ("APP-DEMO-0002", "", 1, (0, 1, 0, 0), 0, False, False, 0, 2, 0, "CMDB"),
            ("APP-DEMO-0003", "", 0, (0, 0, 0, 0), 0, False, False, 0, 1, 0, "CMDB"),
            ("APP-DEMO-0009", "", 1, (1, 0, 0, 0), 0, True, True, 1, 17, 0, "CMDB"),
            ("APP10001", "Sample Document Portal", 8, (0, 8, 0, 0), 0, True, True, 6, 6, 1, "Salus"),
            ("APP10002", "Sample Network Security", 1, (0, 1, 0, 0), 0, True, True, 5, 0, 1, "Salus")]

    def yes(v, label):
        return f'<i class="bi {"bi-check-circle-fill" if v else "bi-dash-circle"}" title="{label}: {"yes" if v else "missing"}"></i>'
    rows = "".join(f'''<tr><td data-label="App ID"><a class="row-link font-monospace" href="app-detail.html">{a}</a><div class="cell-sub">{n or "No name"}</div></td>
<td data-label="Open findings"><div class="mini-sev">{sevbar(list(zip(("Critical", "High", "Medium", "Low"), s)), "sevbar-sm") if o else '<span class="sevbar sevbar-sm"></span>'}<strong>{o}</strong></div></td>
<td data-label="Past SLO" class="num{" text-overdue" if p else ""}">{p or "—"}</td>
<td data-label="Contacts" class="yes-no">{yes(sup, "Support team")} Support &nbsp;{yes(own, "Owner")} Owner{f' <span class="text-body-secondary small">· {c}</span>' if c else ""}{'' if sup else ' <span class="badge text-bg-warning ms-1">Can’t be emailed</span>'}</td>
<td data-label="Servers" class="num">{sv or "—"}</td><td data-label="Cloud accounts" class="num">{ca or "—"}</td>
<td data-label="Source"><span class="badge text-bg-light border">{src}</span></td></tr>''' for a, n, o, s, p, sup, own, c, sv, ca, src in apps)
    return f'''
{page_head('Applications <span class="tab-count">19</span>', "Who owns what, and who gets the emails.", '<a class="btn btn-primary btn-sm" href="#"><i class="bi bi-plus-lg me-1"></i>Register application</a>')}
{note("New columns: open findings (with a severity bar) and past SLO, so this list answers “which applications are in trouble” without the dashboard. Contacts become two ticks plus a warning when the application can’t be emailed. Needs per-application counts in the list query (see README).")}
<div class="card">
  <div class="filter-bar">
    <input class="form-control form-control-sm search" type="search" placeholder="App ID, name, service or contact email" aria-label="Search">
    <select class="form-select form-select-sm" aria-label="Contacts"><option>Any contacts</option><option>No contacts at all</option><option>No support team</option><option>No application owner</option></select>
    <select class="form-select form-select-sm" aria-label="Source"><option>Any source</option><option>Added in Herald</option><option>CMDB</option><option>Salus</option></select>
    <select class="form-select form-select-sm" aria-label="Findings"><option>Any findings</option><option>Has open findings</option><option>Has past-SLO findings</option></select>
    <button class="btn btn-sm btn-dark" type="button">Filter</button>
  </div>
  <div class="table-responsive"><table class="table h-table table-hover table-stack">
    <thead><tr><th>Application</th><th>Open findings</th><th class="num">Past SLO</th><th>Contacts</th><th class="num">Servers</th><th class="num">Cloud accounts</th><th>Source</th></tr></thead>
    <tbody>{rows}</tbody></table></div>
  {pagination("Showing 10 of 19 · sorted by open Critical, then High", 2)}
</div>'''


# --- Cloud ----------------------------------------------------------------------------------------------------------

def cloud_findings(data):
    return f'''
{page_head("Cloud", "", '<a class="btn btn-outline-secondary btn-sm" href="#"><i class="bi bi-download me-1"></i>CSV</a><a class="btn btn-primary btn-sm" href="imports.html"><i class="bi bi-upload me-1"></i>Upload Salus report</a>')}
{cloud_tabs("findings")}
<div class="d-flex flex-wrap gap-2 align-items-center mb-3"><strong class="me-1">311 open</strong>{sev_counts([("Critical", 44), ("High", 76), ("Medium", 117), ("Low", 74)], "cloud-findings.html")}<a class="sev-count" href="#"><i class="bi bi-alarm text-danger"></i>Past SLO <b>186</b></a><a class="sev-count" href="#"><i class="bi bi-exclamation-triangle text-warning"></i>No App ID <b>114</b></a></div>
{note("Cloud findings and Cloud accounts share one “Cloud” heading with tabs, matching the nav group. The nine filter drop-downs shrink to four plus “More filters”; active filters show as chips you can remove. Ticking rows reveals a dark bulk bar (try it) instead of the always-visible form under the table.")}
<div class="card">
  <div class="filter-bar">
    <input class="form-control form-control-sm search" type="search" placeholder="CVE, package, image, asset or Alert ID" aria-label="Search">
    <select class="form-select form-select-sm" aria-label="Status"><option>Open</option><option>Remediated</option><option>Any status</option></select>
    <select class="form-select form-select-sm" aria-label="Severity"><option>Any severity</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option><option>Info</option></select>
    <input class="form-control form-control-sm w-auto" placeholder="App ID" aria-label="App ID">
    <button class="btn btn-sm btn-outline-secondary" type="button" data-bs-toggle="collapse" data-bs-target="#more"><i class="bi bi-sliders me-1"></i>More filters <span class="badge text-bg-primary">1</span></button>
    <button class="btn btn-sm btn-dark" type="button">Filter</button>
  </div>
  <div class="collapse more-filters" id="more"><div class="row g-2">
    <div class="col-sm-6 col-lg-3"><select class="form-select form-select-sm" aria-label="Asset type"><option>Any asset type</option><option>Container Image</option><option>Deployed Image</option><option>Host</option><option>Serverless</option></select></div>
    <div class="col-sm-6 col-lg-3"><select class="form-select form-select-sm" aria-label="Who fixes it"><option>Anyone handles it</option><option>Application team</option><option>Any resolver team</option></select></div>
    <div class="col-sm-6 col-lg-3"><select class="form-select form-select-sm" aria-label="Counted"><option>Counted or not</option><option>Counted</option><option>Waiting for approval</option><option>Not counted</option><option>False positive</option><option>Risk accepted</option></select></div>
    <div class="col-sm-6 col-lg-3"><select class="form-select form-select-sm" aria-label="App ID"><option>Assigned or not</option><option>Unassigned</option><option>Has an App ID</option></select></div>
    <div class="col-sm-6 col-lg-3"><select class="form-select form-select-sm" aria-label="SLO"><option>Any SLO</option><option selected>Past SLO date</option></select></div>
    <div class="col-sm-6 col-lg-3"><select class="form-select form-select-sm" aria-label="Last scan"><option>Any last scan</option><option>Not seen in 90+ days</option></select></div>
  </div></div>
  <div class="filter-chips"><span class="text-body-secondary">Filtered by</span><span class="filter-chip">Open<button type="button" aria-label="Remove">×</button></span><span class="filter-chip">Past SLO date<button type="button" aria-label="Remove">×</button></span><a class="ms-1" href="#">Clear all</a></div>
  {bulk_bar()}
  {cloud_table(data["list"], show_app=True, show_account=False)}
  {pagination("Showing 1–12 of 186", 16)}
</div>'''


def cloud_accounts():
    accts = [("AWS", "012345678901", "payments-prod", "", None, 17, 8), ("AWS", "012345678902", "payments-nonprod", "", None, 10, 4),
             ("AWS", "078901234567", "network-hub", "", None, 10, 10), ("AWS", "111122223333", "demo-svc-aws-prd-0000101", "PRD", "APP10001", 9, 1),
             ("AWS", "12345678902", "payments-nonprod", "", None, 30, 8), ("AWS", "210987654321", "portal-prod", "", None, 37, 1),
             ("AWS", "345678901234", "data-platform-prod", "", None, 13, 0), ("AWS", "444455556666", "demo-svc-aws-npd-0000102", "NPD", "APP10002", 1, 0),
             ("AWS", "567890123456", "legacy-batch", "", None, 22, 22), ("Azure", "7c1e9a52-…-1a2b3c4d5e01", "sub-payments-dr", "", None, 34, 7),
             ("Azure", "7c1e9a52-…-1a2b3c4d5e03", "sub-analytics-prod", "", None, 33, 0), ("Azure", "7c1e9a52-…-1a2b3c4d5e04", "sub-sandbox-eu", "", None, 16, 16)]
    icon = {"AWS": "bi-amazon", "Azure": "bi-microsoft", "Google Cloud": "bi-google"}
    rows = "".join(f'''<tr><td data-label="Account"><i class="bi {icon[p]} me-2 text-body-secondary" title="{p}"></i><a class="row-link" href="cloud-account-detail.html">{n}</a><div class="cell-sub font-monospace">{p} · {i}</div></td>
<td data-label="Environment">{e or "—"}</td>
<td data-label="App ID">{f'<a href="app-detail.html">{a}</a>' if a else '<span class="badge text-bg-warning">No App ID</span>'}</td>
<td data-label="Open findings" class="num">{o}</td>
<td data-label="Reaching nobody" class="num">{f'<span class="text-overdue">{u}</span>' if (u and not a) else (u or "—")}</td>
<td data-label="" class="text-end">{'' if a else ('<a class="btn btn-sm btn-outline-primary py-0" href="cloud-account-detail.html">Assign</a>' if u else '<span class="small text-body-secondary">Findings carry their own</span>')}</td></tr>''' for p, i, n, e, a, o, u in accts)
    return f'''
{page_head("Cloud", "", '<a class="btn btn-outline-secondary btn-sm" href="#"><i class="bi bi-plus-lg me-1"></i>Add cloud account</a>')}
{cloud_tabs("accounts")}
<div class="callout callout-warn mb-3 d-flex flex-wrap justify-content-between align-items-center gap-2"><div><div class="callout-title">13 accounts need an App ID</div>Their 113 open findings have no App ID of their own, so they reach nobody. 3 more accounts have no App ID but every finding carries one.</div><a class="btn btn-sm btn-warning" href="#">Show the 13</a></div>
{note("A new “Reaching nobody” column ranks unassigned accounts by how much they matter: legacy-batch (22) before sub-analytics-prod (0). Today’s banner says 16 accounts, counting ones whose findings already reach a team.")}
<div class="card">
  <div class="filter-bar">
    <input class="form-control form-control-sm search" type="search" placeholder="Account ID, name or App ID" aria-label="Search">
    <select class="form-select form-select-sm" aria-label="Assigned"><option>Assigned or not</option><option>No App ID</option><option>Needs an App ID</option><option>Has an App ID</option></select>
    <select class="form-select form-select-sm" aria-label="Provider"><option>Any provider</option><option>AWS</option><option>Azure</option><option>Google Cloud</option><option>Other</option></select>
    <button class="btn btn-sm btn-dark" type="button">Filter</button>
  </div>
  <div class="table-responsive"><table class="table h-table table-hover table-stack">
    <thead><tr><th>Account</th><th>Environment</th><th>App ID</th><th class="num">Open findings</th><th class="num">Reaching nobody</th><th></th></tr></thead><tbody>{rows}</tbody></table></div>
  {pagination("Showing 12 of 18", 2)}
</div>'''


# --- Servers --------------------------------------------------------------------------------------------------------

SERVER_ROWS = [
    ("High", "386313", "Notepad++ Updater Hijacking Vulnerability", True, "APP-DEMO-0001", "DEMO-HOST-0002", "192.0.2.11", "—", 95, "14 Jan 2027", "", False),
    ("High", "999010", "QA Sync Server Finding", False, None, "QA-UNASSIGNED-SRV", "192.0.2.202", "—", 70, "15 Jan 2027", "", False),
    ("High", "999091", "QA P9 AppScope Vuln", False, "APP-DEMO-0002", "QA-P9-SRV", "192.0.2.240", "—", 70, "15 Jan 2027", "", False),
    ("High", "999093", "QA P9 Reopen Vuln", False, "APP-DEMO-0001", "DEMO-HOST-0001", "192.0.2.10", "—", 70, "15 Jan 2027", "", True),
    ("Medium", "387165", "Notepad++ String Injection Vulnerability (CVE-2026-3008, CVE-2026-6539)", False, "APP-DEMO-0001", "DEMO-HOST-0002", "192.0.2.11", "—", 71, "15 Mar 2027", "", False),
    ("Medium", "389788", "Notepad++ Auto-Updater Traffic Hijacking Vulnerability", False, "APP-DEMO-0001", "DEMO-HOST-0002", "192.0.2.11", "—", 50, "15 Mar 2027", "", False),
    ("Low", "38173", "SSL Certificate - Signature Verification Failed Vulnerability", False, "APP-DEMO-0001", "DEMO-HOST-0003", "192.0.2.12", "3389/TCP", 50, "5 Jul 2025", "past", False),
    ("Low", "45002", "Global User List Found Using Other QIDS", False, "APP-DEMO-0001", "DEMO-HOST-0004", "192.0.2.13", "—", 50, "5 Jul 2025", "past", False),
]


def server_findings():
    rows = "".join(f'''<tr><td class="col-check"><input class="form-check-input" type="checkbox" name="ids" aria-label="Select QID {q}"></td>
<td data-label="Severity">{sev(s)}</td>
<td data-label="Vulnerability"><a class="row-link" href="server-finding-detail.html">{t}</a>{' <span class="badge text-bg-danger">KEV</span>' if kev else ""}{' <span class="badge text-bg-warning">Reopened</span>' if reop else ""}<div class="cell-sub">QID {q}{f" · {ports}" if ports != "—" else ""}</div></td>
<td data-label="App ID">{f'<a href="app-detail.html">{a}</a>' if a else '<span class="badge text-bg-warning">No App ID</span>'}</td>
<td data-label="Server"><a href="#">{srv}</a><div class="cell-sub font-monospace">{ip}</div></td>
<td data-label="QDS" class="num">{qds}</td>
<td data-label="SLO">{f'<span class="text-overdue"><i class="bi bi-alarm me-1"></i>{slo}</span>' if past else slo}</td></tr>''' for s, q, t, kev, a, srv, ip, ports, qds, slo, past, reop in SERVER_ROWS)
    return f'''
{page_head("Servers", "", '<a class="btn btn-outline-secondary btn-sm" href="#"><i class="bi bi-download me-1"></i>CSV</a><a class="btn btn-primary btn-sm" href="imports.html"><i class="bi bi-upload me-1"></i>Upload Qualys report</a>')}
{server_tabs("findings")}
<div class="d-flex flex-wrap gap-2 align-items-center mb-3"><strong class="me-1">13 open</strong>{sev_counts([("Critical", 1), ("High", 5), ("Medium", 3), ("Low", 4)])}<a class="sev-count" href="#"><i class="bi bi-alarm text-danger"></i>Past SLO <b>5</b></a><a class="sev-count" href="#"><i class="bi bi-exclamation-octagon text-danger"></i>KEV <b>2</b></a></div>
{note("Same pattern as Cloud: one heading, tabs for Findings, Servers and the two to-do lists that were links (“Unmatched hosts”). The SLO column is new on this list: today it shows only on the detail page.")}
<div class="card">
  <div class="filter-bar">
    <input class="form-control form-control-sm search" type="search" placeholder="QID, title, server, host or IP" aria-label="Search">
    <select class="form-select form-select-sm" aria-label="Status"><option>Open</option><option>Remediated</option><option>Any status</option></select>
    <select class="form-select form-select-sm" aria-label="Severity"><option>Any severity</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
    <input class="form-control form-control-sm w-auto" placeholder="App ID" aria-label="App ID">
    <button class="btn btn-sm btn-outline-secondary" type="button"><i class="bi bi-sliders me-1"></i>More filters</button>
    <button class="btn btn-sm btn-dark" type="button">Filter</button>
  </div>
  {bulk_bar()}
  <div class="table-responsive"><table class="table h-table table-hover table-stack">
    <thead><tr><th class="col-check"><input class="form-check-input" type="checkbox" data-check-all="ids" aria-label="Select all"></th><th>Severity</th><th>Vulnerability</th><th>App ID</th><th>Server</th><th class="num">QDS</th><th>SLO</th></tr></thead><tbody>{rows}</tbody></table></div>
  {pagination("Showing 8 of 13", 1)}
</div>'''


def servers():
    srv = [("DEMO-HOST-0001", "APP-DEMO-0001", "Staging", "Windows Server 2022 Datacenter", "192.0.2.10", "Operational", 1),
           ("DEMO-HOST-0002", "APP-DEMO-0001", "Staging", "Windows Server 2022 Datacenter", "192.0.2.11", "Retired", 4),
           ("DEMO-HOST-0003", "APP-DEMO-0001", "Staging", "Windows Server 2022 Datacenter", "192.0.2.12", "Operational", 2),
           ("DEMO-HOST-0004", "APP-DEMO-0001", "Staging", "Windows Server 2022 Datacenter", "192.0.2.13", "Operational", 2),
           ("DEMO-HOST-0005", "APP-DEMO-0001", "Staging", "Windows Server 2022 Datacenter", "192.0.2.14", "Operational", 1),
           ("DEMO-HOST-0034", "APP-DEMO-0009", "PRD", "Linux Ubuntu 24.04", "192.0.2.44", "Operational", 1),
           ("QA-UNASSIGNED-SRV", None, "PRD", "Ubuntu 24.04", "192.0.2.202", "Operational", 1),
           ("web01.corp.example", "APP10001", "PRD", "Ubuntu", "192.0.2.210", "Operational", 0)]
    rows = "".join(f'''<tr><td data-label="Name"><a class="row-link" href="#">{n}</a><div class="cell-sub">{os}</div></td>
<td data-label="App ID">{f'<a href="app-detail.html">{a}</a>' if a else '<span class="badge text-bg-warning">No App ID</span>'}</td>
<td data-label="Environment">{e}</td><td data-label="IP" class="font-monospace small">{ip}</td>
<td data-label="Status">{'<span class="h-chip chip-ok">Operational</span>' if st == "Operational" else '<span class="h-chip">Retired</span>'}{' <i class="bi bi-exclamation-triangle text-warning" title="Retired in CMDB, still detected by Qualys"></i>' if st == "Retired" and o else ""}</td>
<td data-label="Open findings" class="num">{o or "—"}</td></tr>''' for n, a, e, os, ip, st, o in srv)
    return f'''
{page_head("Servers", "", '<a class="btn btn-primary btn-sm" href="imports.html"><i class="bi bi-upload me-1"></i>Upload CMDB report</a>')}
{server_tabs("servers")}
<div class="card">
  <div class="filter-bar">
    <input class="form-control form-control-sm search" type="search" placeholder="Name, IP, App ID, CI ID or OS" aria-label="Search">
    <select class="form-select form-select-sm" aria-label="Status"><option>Any status</option><option>Operational</option><option>Retired or non-operational</option></select>
    <select class="form-select form-select-sm" aria-label="Assigned"><option>Assigned or not</option><option>No App ID</option><option>Has an App ID</option></select>
    <select class="form-select form-select-sm" aria-label="Environment"><option>Any environment</option><option>Development</option><option>PRD</option><option>Production</option><option>Staging</option></select>
    <button class="btn btn-sm btn-dark" type="button">Filter</button>
  </div>
  <div class="table-responsive"><table class="table h-table table-hover table-stack">
    <thead><tr><th>Server</th><th>App ID</th><th>Environment</th><th>IP</th><th>Status</th><th class="num">Open findings</th></tr></thead><tbody>{rows}</tbody></table></div>
  {pagination("Showing 8 of 64", 3)}
</div>'''


# --- Teams, false positives, notifications ----------------------------------------------------------------------------

def teams():
    return f'''
{page_head("Resolver teams", "Teams that fix findings for many applications: security agents, network, a cloud platform team.", '<a class="btn btn-primary btn-sm" href="#"><i class="bi bi-plus-lg me-1"></i>Add team</a>')}
<ul class="nav nav-underline section-tabs"><li class="nav-item"><a class="nav-link active" href="#">Teams<span class="tab-count">0</span></a></li><li class="nav-item"><a class="nav-link" href="#">Routing rules<span class="tab-count">0</span></a></li></ul>
<div class="card mb-3"><div class="empty"><i class="bi bi-people"></i><div class="empty-title">No resolver teams yet</div>
  <p class="small mb-3 mx-auto">A finding handed to a team, by a person or a routing rule, stays on its application but goes in the team’s email instead of the application team’s.</p>
  <a class="btn btn-primary btn-sm" href="#"><i class="bi bi-plus-lg me-1"></i>Add the first team</a></div></div>
{note("Below: the same page with teams (example rows; the live app has none). The long explanation that sits above the table today moves into the empty state, where it is needed.")}
<div class="card"><div class="filter-bar"><input class="form-control form-control-sm search" type="search" placeholder="Name, description or email" aria-label="Search"><button class="btn btn-sm btn-dark" type="button">Search</button></div>
<div class="table-responsive"><table class="table h-table table-hover table-stack"><thead><tr><th>Team</th><th>Team email</th><th class="num">Open server</th><th class="num">Open cloud</th><th class="num">By hand</th><th class="num">Rules</th><th>Follow-up</th></tr></thead>
<tbody><tr><td data-label="Team"><a class="row-link" href="#">Windows Platform</a><div class="cell-sub">Patching for all Windows servers</div></td><td data-label="Email">windows.platform@example.com</td><td data-label="Open server" class="num">7</td><td data-label="Open cloud" class="num">—</td><td data-label="By hand" class="num">2</td><td data-label="Rules" class="num">1</td><td data-label="Follow-up"><span class="h-chip chip-warn">Waiting</span></td></tr>
<tr><td data-label="Team"><a class="row-link" href="#">Container Base Images</a><div class="cell-sub">Owns the shared base images</div></td><td data-label="Email">base.images@example.com</td><td data-label="Open server" class="num">—</td><td data-label="Open cloud" class="num">42</td><td data-label="By hand" class="num">0</td><td data-label="Rules" class="num">2</td><td data-label="Follow-up"><span class="h-chip chip-plain">Not notified</span></td></tr></tbody></table></div></div>'''


def false_positives():
    rows = [("#4", "False positive", "Server", "QA P9 Reopen Vuln", "APP-DEMO-0001", "qa.user@example.com", "Cleared", "16 Mar 2027"),
            ("#1", "False positive", "Server", "Notepad++ Curl Security Vulnerability", "APP-DEMO-0001", "qa.user@example.com", "Revoked", "15 Apr 2027"),
            ("#3", "Risk accepted", "Server", "Notepad++ Updater Hijacking Vulnerability", "APP-DEMO-0001", "qa.user@example.com", "Rejected", "16 Mar 2027"),
            ("#2", "Risk accepted", "Server", "Notepad++ Curl Security Vulnerability", "APP-DEMO-0001", "qa.admin@example.com", "Withdrawn", "16 Mar 2027")]
    body = "".join(f'''<tr><td data-label="#"><a class="row-link" href="#">{n}</a></td>
<td data-label="Type"><span class="badge {"text-bg-secondary" if t == "False positive" else "text-bg-success"}">{t}</span></td>
<td data-label="Covers"><div class="cell-trunc">{v}</div><div class="cell-sub">{src} findings · 1 finding</div></td><td data-label="App ID"><a href="app-detail.html">{a}</a></td>
<td data-label="Requested">16 Dec 2026<div class="cell-sub">{who}</div></td><td data-label="Status"><span class="h-chip">{st}</span></td><td data-label="Review by">{rv}</td></tr>''' for n, t, src, v, a, who, st, rv in rows)
    return f'''
{page_head("False positives and risk acceptances", "", '<a class="btn btn-outline-secondary btn-sm" href="#"><i class="bi bi-download me-1"></i>Export approved for the scanner team</a>')}
<ul class="nav nav-underline section-tabs">
  <li class="nav-item"><a class="nav-link" href="#">Waiting for approval<span class="tab-count">0</span></a></li>
  <li class="nav-item"><a class="nav-link" href="#">Approved<span class="tab-count">0</span></a></li>
  <li class="nav-item"><a class="nav-link" href="#">Expiring in 30 days<span class="tab-count">0</span></a></li>
  <li class="nav-item"><a class="nav-link active" href="#">Rejected, expired and closed<span class="tab-count">9</span></a></li></ul>
<div class="callout callout-info mb-3 small"><i class="bi bi-info-circle me-1"></i>To ask, tick findings on a findings list (or open one) and choose <strong>Mark as false positive…</strong>. An Administrator other than the requester decides. Approved ones stop counting until their review date.</div>
<div class="card">
  <div class="filter-bar"><input class="form-control form-control-sm search" type="search" placeholder="#, QID, CVE, App ID, RITM, requester or text" aria-label="Search">
    <select class="form-select form-select-sm" aria-label="Type"><option>Any type</option><option>False positive</option><option>Risk accepted</option></select>
    <select class="form-select form-select-sm" aria-label="Source"><option>Cloud and server</option><option>Server</option><option>Cloud</option></select>
    <select class="form-select form-select-sm" aria-label="Scope"><option>Any scope</option><option>Only these findings</option><option>This QID / CVE on one application</option><option>This QID / CVE everywhere</option></select>
    <button class="btn btn-sm btn-dark" type="button">Filter</button></div>
  <div class="table-responsive"><table class="table h-table table-hover table-stack"><thead><tr><th>#</th><th>Type</th><th>Covers</th><th>App ID</th><th>Requested</th><th>Status</th><th>Review by</th></tr></thead><tbody>{body}</tbody></table></div>
  {pagination("Showing 4 of 9", 1)}
</div>'''


def notifications():
    return f'''
{page_head("Notifications", "Emails to application and resolver teams, and whether they answered.", '<a class="btn btn-primary btn-sm" href="#"><i class="bi bi-envelope me-1"></i>Email application teams</a>')}
<ul class="nav nav-underline section-tabs">
  <li class="nav-item"><a class="nav-link active" href="#">Follow-ups<span class="tab-count warn">2</span></a></li><li class="nav-item"><a class="nav-link" href="#">Send</a></li>
  <li class="nav-item"><a class="nav-link" href="#">Batches<span class="tab-count">17</span></a></li><li class="nav-item"><a class="nav-link" href="#">Sent emails<span class="tab-count">18</span></a></li></ul>
<div class="stat-strip">{stat("Waiting", 2, "for the team", "warn")}{stat("Overdue", 0, "no answer in 7+ days")}{stat("Responded", 0)}{stat("Escalated", 0, "to the owner")}</div>
<div class="card">
  <div class="filter-bar"><input class="form-control form-control-sm search" type="search" placeholder="App ID" aria-label="App ID">
    <select class="form-select form-select-sm" aria-label="State"><option>Open</option><option>Overdue</option><option>Waiting for the team</option><option>Team responded</option><option>Escalated to the owner</option><option>Closed</option><option>All</option></select>
    <select class="form-select form-select-sm" aria-label="Source"><option>Cloud and server</option><option>Cloud findings</option><option>Server findings</option></select><button class="btn btn-sm btn-dark" type="button">Filter</button></div>
  <div class="table-responsive"><table class="table h-table table-hover table-stack"><thead><tr><th>App ID or team</th><th>Findings</th><th>Status</th><th>First emailed</th><th class="num">Waiting</th><th class="num">Reminders</th><th>Open, first → latest</th></tr></thead><tbody>
  <tr><td data-label="App ID"><a class="row-link" href="#">APP-DEMO-0001</a></td><td data-label="Findings"><i class="bi bi-hdd-rack me-1"></i>Server</td><td data-label="Status"><span class="h-chip chip-warn">Waiting</span></td><td data-label="First emailed">16 Dec 2026</td><td data-label="Waiting" class="num">0 days</td><td data-label="Reminders" class="num">2</td><td data-label="Open"><span class="tabular">8 → 5</span> <i class="bi bi-arrow-down-right text-success" title="Going down"></i></td></tr>
  <tr><td data-label="App ID"><a class="row-link" href="app-detail.html">APP10001</a></td><td data-label="Findings"><i class="bi bi-cloud me-1"></i>Cloud</td><td data-label="Status"><span class="h-chip chip-warn">Waiting</span></td><td data-label="First emailed">16 Dec 2026</td><td data-label="Waiting" class="num">0 days</td><td data-label="Reminders" class="num">2</td><td data-label="Open"><span class="tabular">8 → 7</span> <i class="bi bi-arrow-down-right text-success" title="Going down"></i></td></tr>
  </tbody></table></div>
</div>'''


def imports():
    hist = [(33, "Qualys server findings", "qa_p9_reopen.csv", "—", "—", "—", "16 Dec 2026 23:21"), (31, "Qualys server findings", "qa_p9_later.csv", "2", "—", "—", "16 Dec 2026 23:21"),
            (29, "CMDB servers", "qa_p9_cmdb.csv", "1", "—", "—", "16 Dec 2026 23:21"), (26, "Salus cloud findings", "qa_wh_salus.csv", "1", "—", "—", "16 Dec 2026 22:17"),
            (18, "Salus cloud findings", "container_scan_2026-12-02.xlsx", "58", "39", "—", "16 Dec 2026 21:37"),
            (17, "Salus cloud findings", "container_scan_2026-10-28.csv", "—", "—", "239", "16 Dec 2026 21:37"),
            (16, "Salus cloud findings", "container_scan_2026-08-29.csv", "291", "—", "—", "16 Dec 2026 21:37")]
    icon = {"Qualys server findings": "bi-hdd-rack", "CMDB servers": "bi-hdd-stack", "Salus cloud findings": "bi-cloud"}
    rows = "".join(f'''<tr><td data-label="#"><a class="row-link" href="#">{n}</a></td><td data-label="Kind"><i class="bi {icon[k]} me-1 text-body-secondary"></i>{k}</td><td data-label="File" class="cell-trunc">{f}</td>
<td data-label="Status"><span class="h-chip chip-ok">Applied</span></td><td data-label="New" class="num">{a}</td><td data-label="Updated" class="num">{u}</td><td data-label="Rejected" class="num{" text-overdue" if r != "—" else ""}">{r}</td><td data-label="Uploaded">{w}<div class="cell-sub">qa.admin@example.com</div></td></tr>''' for n, k, f, a, u, r, w in hist)
    return f'''
{page_head("Imports", "Upload a report, check what will change, then apply it.")}
<div class="row g-3 mb-3">
  <div class="col-lg-8"><div class="card h-100"><div class="card-header"><h2 class="card-title-sm">Upload a file</h2></div><div class="card-body">
    <div class="kind-choice mb-3">
      <label class="kind-card"><input class="form-check-input mt-1" type="radio" name="kind" checked><i class="bi bi-cloud"></i><span><strong>Salus</strong><br><span class="text-body-secondary">Cloud findings</span></span></label>
      <label class="kind-card"><input class="form-check-input mt-1" type="radio" name="kind"><i class="bi bi-hdd-rack"></i><span><strong>Qualys</strong><br><span class="text-body-secondary">Server findings</span></span></label>
      <label class="kind-card"><input class="form-check-input mt-1" type="radio" name="kind"><i class="bi bi-hdd-stack"></i><span><strong>CMDB</strong><br><span class="text-body-secondary">Servers and App IDs</span></span></label>
    </div>
    <div class="dropzone"><i class="bi bi-file-earmark-arrow-up fs-3 d-block mb-1"></i>Choose a CSV, .xlsx or .xlsm file<div class="small">For Excel, the first worksheet is read.</div><input class="form-control form-control-sm mt-2 mx-auto w-auto" type="file" aria-label="File"></div>
    <button class="btn btn-primary btn-sm mt-3" type="button">Upload and preview</button></div></div></div>
  <div class="col-lg-4"><div class="card h-100"><div class="card-header"><h2 class="card-title-sm">How it works</h2></div><div class="card-body"><ol class="steps">
    <li><strong>Upload.</strong> Herald reads the file in the background.</li><li><strong>Preview.</strong> See what is new, updated and rejected. Nothing is live yet.</li><li><strong>Apply.</strong> Then findings, servers and App IDs change.</li></ol>
    <p class="small text-body-secondary mb-0">One import of each kind can be open at a time.</p></div></div></div>
</div>
{note("The three kinds become choice cards with icons, so the most common mistake (uploading a Qualys file as Salus) is less likely. The Cloud and Servers nav menus link here with the kind already picked (?kind=salus).")}
<div class="card"><div class="card-header"><h2 class="card-title-sm">History</h2></div>
  <div class="table-responsive"><table class="table h-table table-hover table-stack"><thead><tr><th>#</th><th>Kind</th><th>File</th><th>Status</th><th class="num">New</th><th class="num">Updated</th><th class="num">Rejected</th><th>Uploaded</th></tr></thead><tbody>{rows}</tbody></table></div>
  {pagination("Showing 7 of 33", 2)}</div>'''


def settings():
    sections = [("General", [("Findings policy", "bi-sliders", True), ("Email", "bi-envelope", False)]),
                ("Access", [("Users", "bi-person", False), ("Roles", "bi-person-badge", False), ("Service accounts", "bi-robot", False)]),
                ("Integrations", [("Webhooks", "bi-broadcast", False)]),
                ("Records", [("Audit log", "bi-journal-text", False)])]
    side = "".join(f'<div class="nav-group">{g}</div>' + "".join(f'<a class="nav-link{" active" if a else ""}" href="#"><i class="bi {i}"></i>{n}</a>' for n, i, a in items) for g, items in sections)
    slo = "".join(f'<div><label class="form-label small d-flex align-items-center gap-2" for="slo-{s}">{sev(s)}</label><div class="input-group input-group-sm"><input class="form-control" id="slo-{s}" type="number" value="{v}"><span class="input-group-text">days</span></div></div>'
                  for s, v in (("Critical", 15), ("High", 30), ("Medium", 90), ("Low", 180)))
    return f'''
{page_head("Settings")}
<div class="row g-3">
  <div class="col-md-3 col-xl-2"><nav class="nav flex-column settings-nav" aria-label="Settings">{side}</nav></div>
  <div class="col-md-9 col-xl-8">
    <form>
    <div class="card mb-3"><div class="card-header"><h2 class="card-title-sm">Server finding SLO</h2></div><div class="card-body">
      <p class="small text-body-secondary">Days after Qualys first detected it. Qualys gives no due date, so Herald uses these. Cloud findings keep the SLO date Salus gives them. Info findings have no SLO.</p>
      <div class="slo-grid">{slo}</div></div></div>
    <div class="card mb-3"><div class="card-header"><h2 class="card-title-sm">Not seen and follow-ups</h2></div><div class="card-body"><div class="row g-3">
      <div class="col-sm-6"><label class="form-label small fw-semibold" for="ns">Not seen after</label><div class="input-group input-group-sm"><input class="form-control" id="ns" type="number" value="90"><span class="input-group-text">days</span></div>
        <div class="form-text">An open finding the scanner hasn’t reported for this long counts as Not seen.</div></div>
      <div class="col-sm-6"><label class="form-label small fw-semibold" for="fo">Follow-up overdue after</label><div class="input-group input-group-sm"><input class="form-control" id="fo" type="number" value="7"><span class="input-group-text">days</span></div>
        <div class="form-text">A team that hasn’t answered for this long is shown as Overdue.</div></div></div></div></div>
    <div class="card mb-3"><div class="card-header"><h2 class="card-title-sm">Resolver teams</h2></div><div class="card-body">
      <div class="form-check form-switch"><input class="form-check-input" type="checkbox" role="switch" id="sh" checked><label class="form-check-label" for="sh">Application teams see findings handed to resolver teams</label></div>
      <div class="form-text">On: users still see them, marked with the team that fixes them. Off: users see only what their own team must fix. Administrators and Operation always see everything.</div></div></div>
    <div class="d-flex justify-content-end"><button class="btn btn-primary btn-sm" type="button">Save</button></div>
    </form>
  </div>
</div>
{note("Settings keeps its side navigation but groups the seven pages (General, Access, Integrations, Records) and puts each policy topic in its own card. SLO days sit next to their severity pill.")}'''
