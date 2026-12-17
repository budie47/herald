"""Shared layout, navigation and helpers for the Herald 2 redesign mockups.

The mockups are static HTML. This script only exists so the nav and page header are written once; a later build
turns the same markup into templates/base.html and the partials named in README.md.
"""

from datetime import date

TODAY = date(2026, 12, 16)
MONTHS = "Jan Feb Mar Apr May Jun Jul Aug Sep Oct Nov Dec".split()

USER = {"name": "QA Admin", "initials": "QA", "email": "qa.admin@example.com", "role": "Superadmin"}

# Nav counts. dispositions_pending and open_imports exist today (context processors); the Cloud and Servers
# counts are new and need a small context processor (see README, "Backend needs").
NAV_COUNTS = {"fp_pending": 0, "imports_open": 0, "cloud_need_app": 13, "servers_need_app": 1, "unmatched_hosts": 0}


def d(value):
    """'2026-12-20' -> '20 Dec 2026'."""
    if not value or value == "None":
        return "—"
    y, m, day = (int(x) for x in str(value)[:10].split("-"))
    return f"{day} {MONTHS[m - 1]} {y}"


def days_until(value):
    y, m, day = (int(x) for x in str(value)[:10].split("-"))
    return (date(y, m, day) - TODAY).days


def sev(name, extra=""):
    return f'<span class="sev sev-{name.lower()}{(" " + extra) if extra else ""}">{name}</span>'


def slo_cell(value):
    if not value or value == "None":
        return '<span class="text-body-secondary">—</span>'
    left = days_until(value)
    if left < 0:
        return f'<span class="text-overdue" title="Past SLO by {-left} days"><i class="bi bi-alarm me-1"></i>{d(value)}</span>'
    if left <= 7:
        return f'<span class="text-due-soon" title="Due in {left} days">{d(value)}</span><div class="cell-sub">in {left} day{"s" if left != 1 else ""}</div>'
    return d(value)


def stat(label, value, note="", tone="", href=None):
    tag = "a" if href else "div"
    attr = f' href="{href}"' if href else ""
    tone_class = f" is-{tone}" if tone else ""
    note_html = f'<div class="stat-note">{note}</div>' if note else ""
    return (f'<{tag} class="card stat-card"{attr}><div class="stat-label">{label}</div>'
            f'<div class="stat{tone_class}">{value}</div>{note_html}</{tag}>')


def sevbar(counts, extra_class=""):
    """counts: list of (severity, n). Widths are set by herald.js from data-width."""
    total = sum(n for _, n in counts) or 1
    segs = "".join(f'<span class="seg sev-{s.lower()}" data-width="{n * 100 / total:.1f}" title="{n} {s}"></span>'
                   for s, n in counts if n)
    return f'<div class="sevbar {extra_class}" role="img" aria-label="{", ".join(f"{n} {s}" for s, n in counts)}">{segs}</div>'


def sev_counts(counts, href="#"):
    return "".join(f'<a class="sev-count" href="{href}"><span class="dot sev-{s.lower()}"></span>{s} <b>{n}</b></a>'
                   for s, n in counts)


def note(text):
    return f'<div class="mock-note">{text}</div>'


def back(label, href):
    return f'<a class="page-back" href="{href}"><i class="bi bi-arrow-left"></i>{label}</a>'


def tabs(items, active):
    """items: list of (key, label, href, count, warn)."""
    out = ['<ul class="nav nav-underline section-tabs">']
    for key, label, href, count, warn in items:
        cls = " active" if key == active else ""
        cur = ' aria-current="page"' if key == active else ""
        cnt = "" if count is None else f'<span class="tab-count{" warn" if warn else ""}">{count}</span>'
        out.append(f'<li class="nav-item"><a class="nav-link{cls}" href="{href}"{cur}>{label}{cnt}</a></li>')
    out.append("</ul>")
    return "".join(out)


def cloud_tabs(active):
    return tabs([("findings", "Findings", "cloud-findings.html", 311, False),
                 ("accounts", "Cloud accounts", "cloud-accounts.html", 18, False),
                 ("need", "Need an App ID", "cloud-accounts.html", 13, True)], active)


def server_tabs(active):
    return tabs([("findings", "Findings", "server-findings.html", 13, False),
                 ("servers", "Servers", "servers.html", 64, False),
                 ("hosts", "Unmatched Qualys hosts", "servers.html", 0, False),
                 ("need", "Servers without an App ID", "servers.html", 1, True)], active)


def pagination(text, pages=3):
    items = ['<li class="page-item disabled"><span class="page-link">&lsaquo;</span></li>']
    shown = list(range(1, pages + 1)) if pages <= 5 else [1, 2, 3, None, pages]
    for p in shown:
        if p is None:
            items.append('<li class="page-item disabled"><span class="page-link">…</span></li>')
            continue
        items.append(f'<li class="page-item{" active" if p == 1 else ""}"><a class="page-link" href="#">{p}</a></li>')
    items.append('<li class="page-item"><a class="page-link" href="#">&rsaquo;</a></li>')
    return (f'<div class="list-foot"><span>{text}</span><div class="d-flex gap-2 align-items-center">'
            '<select class="form-select form-select-sm w-auto" aria-label="Rows per page"><option>25 per page</option><option>50 per page</option><option>100 per page</option></select>'
            f'<ul class="pagination pagination-sm">{"".join(items)}</ul></div></div>')


# --- Navigation ---------------------------------------------------------------------------------------------------

def _badge(n, title, tone="warning"):
    return f'<span class="badge text-bg-{tone} nav-badge" title="{title}">{n}</span>' if n else ""


def nav(active="", open_menu=None, collapse_open=False, counts=None, sending=False):
    c = dict(NAV_COUNTS, **(counts or {}))

    def link(key, label, href, icon, badge=""):
        cls = " active" if key == active else ""
        cur = ' aria-current="page"' if key == active else ""
        return (f'<li class="nav-item"><a class="nav-link{cls}" href="{href}"{cur}>'
                f'<i class="bi {icon} nav-ico"></i>{label}{badge}</a></li>')

    def menu(key, label, icon, badge, items):
        is_open = open_menu == key
        cls = (" active" if key == active else "") + (" show" if is_open else "")
        body = []
        for it in items:
            if it == "-":
                body.append('<li><hr class="dropdown-divider"></li>')
            elif it[0] == "header":
                body.append(f'<li><h6 class="dropdown-header">{it[1]}</h6></li>')
            else:
                text, href, ic, extra = it
                body.append(f'<li><a class="dropdown-item" href="{href}"><i class="bi {ic}"></i>{text}{extra}</a></li>')
        return (f'<li class="nav-item dropdown{" show" if is_open else ""}">'
                f'<a class="nav-link dropdown-toggle{cls}" href="#" role="button" data-bs-toggle="dropdown" aria-expanded="{"true" if is_open else "false"}">'
                f'<i class="bi {icon} nav-ico"></i>{label}{badge}</a>'
                f'<ul class="dropdown-menu{" show" if is_open else ""}">{"".join(body)}</ul></li>')

    cloud = menu("cloud", "Cloud", "bi-cloud", _badge(c["cloud_need_app"], "Cloud accounts without an App ID whose open findings reach nobody"), [
        ("Cloud findings", "cloud-findings.html", "bi-bug", '<span class="item-note">311 open</span>'),
        ("Cloud accounts", "cloud-accounts.html", "bi-cloud", '<span class="item-note">18</span>'),
        ("Accounts that need an App ID", "cloud-accounts.html", "bi-exclamation-triangle", _badge(c["cloud_need_app"], "").replace(" nav-badge", "")),
        "-",
        ("Upload a Salus report", "imports.html", "bi-upload", ""),
    ])
    servers = menu("servers", "Servers", "bi-hdd-rack", _badge(c["servers_need_app"] + c["unmatched_hosts"], "Servers without an App ID, and Qualys hosts not matched to CMDB"), [
        ("Server findings", "server-findings.html", "bi-bug", '<span class="item-note">13 open</span>'),
        ("Servers (CMDB)", "servers.html", "bi-hdd-stack", '<span class="item-note">64</span>'),
        ("Unmatched Qualys hosts", "servers.html", "bi-question-diamond", _badge(c["unmatched_hosts"], "").replace(" nav-badge", "") or '<span class="item-note">none</span>'),
        ("Servers without an App ID", "servers.html", "bi-exclamation-triangle", _badge(c["servers_need_app"], "").replace(" nav-badge", "")),
        "-",
        ("Upload a Qualys report", "imports.html", "bi-upload", ""),
        ("Upload a CMDB report", "imports.html", "bi-upload", ""),
    ])
    items = [
        link("dashboard", "Dashboard", "dashboard.html", "bi-speedometer2"),
        link("applications", "Applications", "applications.html", "bi-grid-3x3-gap"),
        cloud,
        servers,
        link("teams", "Teams", "teams.html", "bi-people"),
        link("fp", "False positives", "false-positives.html", "bi-shield-x", _badge(c["fp_pending"], "Waiting for approval")),
        link("notifications", "Notifications", "notifications.html", "bi-envelope-paper"),
        link("imports", "Imports", "imports.html", "bi-upload", _badge(c["imports_open"], "Imports waiting to be applied")),
        link("settings", "Settings", "settings.html", "bi-gear"),
    ]
    sending_html = ""
    if sending:
        sending_html = ('<a class="badge text-bg-primary sending-pill text-decoration-none d-none d-sm-inline-flex align-items-center gap-1" href="notifications.html" title="Send batch 17">'
                        '<i class="bi bi-send"></i>Sending 4 / 12</a>')
    user_open = open_menu == "user"
    user = f'''
    <div class="dropdown{" show" if user_open else ""}">
      <button class="user-btn" type="button" data-bs-toggle="dropdown" aria-expanded="{"true" if user_open else "false"}" aria-label="Account menu for {USER["name"]}">
        <span class="avatar">{USER["initials"]}</span><span class="user-name d-none d-xxl-inline">{USER["name"]}</span><i class="bi bi-chevron-down small opacity-75"></i>
      </button>
      <ul class="dropdown-menu dropdown-menu-end{" show" if user_open else ""}" data-bs-popper="static">
        <li class="px-3 py-2">
          <div class="d-flex align-items-center gap-2"><span class="avatar">{USER["initials"]}</span>
            <div class="small lh-sm"><div class="fw-semibold text-white">{USER["name"]}</div><div class="text-white-50">{USER["email"]}</div></div></div>
          <span class="badge text-bg-secondary mt-2">{USER["role"]}</span>
        </li>
        <li><hr class="dropdown-divider"></li>
        <li><a class="dropdown-item" href="#"><i class="bi bi-key"></i>Change password</a></li>
        <li><h6 class="dropdown-header">Theme</h6></li>
        <li><a class="dropdown-item" href="#" data-theme-choice="light"><i class="bi bi-sun"></i>Light</a></li>
        <li><a class="dropdown-item" href="#" data-theme-choice="dark"><i class="bi bi-moon-stars"></i>Dark</a></li>
        <li><a class="dropdown-item active" href="#" data-theme-choice="auto"><i class="bi bi-circle-half"></i>Match my device</a></li>
        <li><hr class="dropdown-divider"></li>
        <li><button class="dropdown-item" type="button"><i class="bi bi-box-arrow-right"></i>Sign out</button></li>
      </ul>
    </div>'''
    return f'''
<nav class="navbar navbar-expand-xl h-nav" data-bs-theme="dark" aria-label="Main">
  <div class="container-fluid px-3 px-xl-4">
    <a class="navbar-brand" href="dashboard.html"><i class="bi bi-shield-check me-1"></i>Herald</a>
    <div class="d-flex align-items-center gap-2 order-xl-last ms-auto ms-xl-2">
      {sending_html}{user}
      <button class="navbar-toggler border-0" type="button" data-bs-toggle="collapse" data-bs-target="#nav" aria-controls="nav" aria-expanded="{"true" if collapse_open else "false"}" aria-label="Menu">
        <span class="navbar-toggler-icon"></span>
      </button>
    </div>
    <div class="collapse navbar-collapse{" show" if collapse_open else ""}" id="nav">
      <ul class="navbar-nav me-auto gap-xl-1">{"".join(items)}</ul>
    </div>
  </div>
</nav>'''


def banner_import():
    return ('<div class="h-banner d-flex flex-wrap align-items-center justify-content-between gap-2 mb-3">'
            '<span><i class="bi bi-hourglass-split me-1"></i><strong>Salus import 34</strong> (salus report.csv) is waiting to be reviewed. Nothing is live until it is applied.</span>'
            '<a class="btn btn-sm btn-warning" href="imports.html">Review it</a></div>')


def layout(title, active, body, *, open_menu=None, collapse_open=False, counts=None, banner=False, sending=False,
           notes_toggle=True, body_class=""):
    toggle = ('<div class="mock-toolbar"><a class="btn btn-sm btn-light border shadow-sm" href="index.html">All mockups</a>'
              '<button class="btn btn-sm btn-light border shadow-sm" type="button" data-toggle-notes>Hide design notes</button></div>') if notes_toggle else ""
    return f'''<!doctype html>
<html lang="en" data-bs-theme="light">
<head>
  <meta charset="utf-8">
  <meta name="viewport" content="width=device-width, initial-scale=1">
  <title>{title} · Herald</title>
  <link rel="stylesheet" href="assets/vendor/bootstrap/bootstrap.min.css">
  <link rel="stylesheet" href="assets/vendor/bootstrap-icons/bootstrap-icons.min.css">
  <link rel="stylesheet" href="assets/herald-redesign.css">
  <link rel="stylesheet" href="assets/mockup-only.css">
  <script src="assets/vendor/bootstrap/bootstrap.bundle.min.js" defer></script>
  <script src="assets/herald-redesign.js" defer></script>
  <script src="assets/mockup-only.js" defer></script>
</head>
<body class="h-app {body_class}">
{nav(active, open_menu, collapse_open, counts, sending)}
<main class="h-main">
{banner_import() if banner else ""}
{body}
</main>
{toggle}
</body>
</html>
'''
