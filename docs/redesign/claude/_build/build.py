"""Build the Herald 2 redesign mockups.

    python3 docs/redesign/claude/_build/build.py [preview-dir]

Writes the mockup pages next to this folder (docs/redesign/claude/*.html). With a preview-dir, it also writes
self-contained copies there (CSS, JS and the icon font inlined) for tools that can't load linked files.
"""

import base64
import json
import re
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
OUT = HERE.parent
sys.path.insert(0, str(HERE))

from common import layout, note  # noqa: E402
import pages_detail as det  # noqa: E402
import pages_lists as lst  # noqa: E402

DATA = json.loads((HERE / "data.json").read_text())


def nav_showcase():
    def demo(label, html, tall=False):
        return f'<div class="mock-state">{label}</div><div class="nav-demo{" tall" if tall else ""}">{html}</div>'
    from common import nav
    return f'''
<div class="page-head"><div><h1 class="page-title">Navigation</h1><div class="page-sub">Eleven flat items become nine, with Cloud and Servers as menus. Shown at desktop width; see the phone page for the small-screen menu.</div></div></div>
{note("The brand goes back to the old app’s <code>bi-shield-check</code> and bold “Herald”. The user menu shrinks to an avatar (the name shows only on very wide screens) and moves next to the phone menu button, so it is never cut off. Icons show from 1500px up, as in the old app, and always in the phone menu.")}
{demo("1 · Closed (on the Dashboard)", nav("dashboard"))}
{demo("2 · Cloud menu open", nav("cloud", open_menu="cloud"), tall=True)}
{demo("3 · Servers menu open", nav("servers", open_menu="servers"), tall=True)}
<div class="nav-demo-user">{demo("4 · User menu open, with the theme choice", nav("dashboard", open_menu="user"), tall=True).replace("nav-demo tall", "nav-demo tall taller")}</div>
{demo("5 · Every badge showing: 2 false positives waiting, 1 import waiting, an email batch sending", nav("fp", counts={"fp_pending": 2, "imports_open": 1}, sending=True))}
<div class="mock-state">Badges</div>
<div class="card"><div class="table-responsive"><table class="table h-table mb-0"><thead><tr><th>Where</th><th>Count</th><th>Exists today?</th></tr></thead><tbody>
<tr><td>False positives</td><td>Requests waiting for approval</td><td><span class="badge text-bg-success">Yes</span> <code>dispositions_pending</code></td></tr>
<tr><td>Imports</td><td>Imports open (waiting to be reviewed or applied)</td><td><span class="badge text-bg-success">Yes</span> <code>open_imports</code></td></tr>
<tr><td>Cloud, and “Accounts that need an App ID”</td><td>Cloud accounts with no App ID that have open findings with no App ID of their own (13 today)</td><td><span class="badge text-bg-warning">New</span> one cached count</td></tr>
<tr><td>Servers, and its two to-do items</td><td>Qualys hosts not matched to CMDB, plus CMDB servers without an App ID that have open findings (0 + 1 today)</td><td><span class="badge text-bg-warning">New</span> two cached counts</td></tr>
<tr><td>“Sending 4 / 12” pill</td><td>An email batch in progress, from the old app</td><td><span class="badge text-bg-secondary">Optional</span> the batch page already polls it</td></tr>
</tbody></table></div></div>
<div class="mock-state">The global “import waiting” banner, kept</div>
{__import__("common").banner_import()}'''


def phone_page():
    frames = [("dashboard-phone-nav.html", "Menu open, Cloud expanded"), ("dashboard.html", "Menu closed"),
              ("cloud-finding-detail.html", "Cloud finding"), ("server-finding-detail.html", "Server finding"),
              ("app-detail.html", "Application")]
    cells = "".join(f'<div><div class="phone-frame"><iframe src="{src}" title="{cap} at phone width" loading="lazy"></iframe></div><div class="phone-caption">{cap}</div></div>' for src, cap in frames)
    return f'''
<div class="page-head"><div><h1 class="page-title">Phone width (390px)</h1><div class="page-sub">Real pages in 390px frames. Scroll inside each phone.</div></div></div>
{note("Below 1200px the nav collapses into the menu button; the avatar stays visible beside it. Cloud and Servers open in place as indented lists. Tables turn into stacked rows, each value labelled, and detail pages stack the side column under the main one.")}
<div class="phone-row">{cells}</div>'''


PAGES = [
    # file, title, nav key, body, description for the gallery
    ("nav.html", "Navigation", "", nav_showcase, "Nav closed and with each menu open, and the badges."),
    ("phone.html", "Phone width", "", phone_page, "Nav and detail pages in 390px phone frames."),
    ("dashboard.html", "Dashboard", "dashboard", lst.dashboard, "Tiles, severity, weekly trend, top applications."),
    ("applications.html", "Applications", "applications", lst.applications, "List with open findings and contact health."),
    ("app-detail.html", "APP10001", "applications", lambda: det.app_detail(DATA), "Detail: /applications/APP10001/"),
    ("cloud-findings.html", "Cloud findings", "cloud", lambda: lst.cloud_findings(DATA), "Cloud tab group: findings list, filters, bulk bar."),
    ("cloud-accounts.html", "Cloud accounts", "cloud", lst.cloud_accounts, "Cloud tab group: accounts ranked by who they leave out."),
    ("cloud-account-detail.html", "sub-analytics-prod", "cloud", lambda: det.account_detail(DATA), "Detail: /cloud-accounts/10/"),
    ("cloud-finding-detail.html", "CVE-2022-10323", "cloud", det.cloud_finding, "Detail: /cloud-findings/ALR-100103/"),
    ("server-findings.html", "Server findings", "servers", lst.server_findings, "Servers tab group: findings list."),
    ("servers.html", "Servers", "servers", lst.servers, "Servers tab group: CMDB servers."),
    ("server-finding-detail.html", "QID 386313", "servers", det.server_finding, "Detail: /server-findings/4/"),
    ("teams.html", "Resolver teams", "teams", lst.teams, "Empty state and populated example."),
    ("false-positives.html", "False positives", "fp", lst.false_positives, "Tabs with counts, list."),
    ("notifications.html", "Notifications", "notifications", lst.notifications, "Follow-ups with tiles and trend."),
    ("imports.html", "Imports", "imports", lst.imports, "Upload with kind cards, how it works, history."),
    ("settings.html", "Settings", "settings", lst.settings, "Grouped side nav, policy in cards."),
]


def gallery():
    groups = [("Start here", ["nav.html", "phone.html"]),
              ("Detail pages (full mockups)", ["app-detail.html", "cloud-account-detail.html", "cloud-finding-detail.html", "server-finding-detail.html"]),
              ("Main pages", ["dashboard.html", "applications.html", "cloud-findings.html", "cloud-accounts.html", "server-findings.html", "servers.html",
                              "teams.html", "false-positives.html", "notifications.html", "imports.html", "settings.html"])]
    by_file = {p[0]: p for p in PAGES}
    out = ['<div class="page-head"><div><h1 class="page-title">Herald 2 redesign · Claude’s proposal</h1><div class="page-sub">Static mockups with live data from 16 Dec 2026. Bootstrap 5.3 and Bootstrap Icons from static/vendor, no inline scripts or styles. See README.md for the reasoning.</div></div></div>']
    for heading, files in groups:
        out.append(f'<div class="mock-state">{heading}</div><div class="gallery">')
        for f in files:
            _, title, _, _, desc = by_file[f]
            out.append(f'<a href="{f}"><div class="card h-100"><div class="card-body"><div class="fw-semibold">{title}</div><div class="small text-body-secondary">{desc}</div><div class="small font-monospace mt-2">{f}</div></div></div></a>')
        out.append("</div>")
    return "".join(out)


def build():
    written = []
    for file, title, active, fn, _ in PAGES:
        (OUT / file).write_text(layout(title, active, fn()))
        written.append(file)
    (OUT / "index.html").write_text(layout("Redesign mockups", "", gallery(), notes_toggle=False))
    # Phone-only variant: the collapsed menu opened, with the Cloud group expanded.
    (OUT / "dashboard-phone-nav.html").write_text(layout("Dashboard", "dashboard", lst.dashboard(), open_menu="cloud", collapse_open=True, notes_toggle=False))
    return written + ["index.html", "dashboard-phone-nav.html"]


def inline(html):
    """Self-contained copy: inline the stylesheets, scripts and icon font."""
    font = base64.b64encode((OUT / "assets/vendor/bootstrap-icons/fonts/bootstrap-icons.woff2").read_bytes()).decode()

    def css(m):
        text = (OUT / m.group(1)).read_text()
        if "bootstrap-icons" in m.group(1):
            text = re.sub(r'url\("?(?:\./)?fonts/bootstrap-icons\.woff2[^)"]*"?\)', f'url("data:font/woff2;base64,{font}")', text)
            text = re.sub(r',\s*url\("?(?:\./)?fonts/bootstrap-icons\.woff\?[^)]*\)[^;}]*', "", text)
        # The preview tool rejects viewport-height units (its frame grows to fit), so fix them in the copy.
        text = re.sub(r"(\d+)vh", lambda v: f"{int(v.group(1)) * 9}px", text)
        return f"<style>{text}</style>"

    html = re.sub(r'<link rel="stylesheet" href="([^"]+)">', css, html)
    html = re.sub(r'<script src="([^"]+)" defer></script>', lambda m: f"<script>{(OUT / m.group(1)).read_text()}</script>", html)
    # The floating "All mockups" toolbar would land mid-page in a full-length screenshot.
    return re.sub(r'<div class="mock-toolbar">.*?</div>', "", html, flags=re.S)


if __name__ == "__main__":
    files = build()
    print("wrote", len(files), "pages")
    if len(sys.argv) > 1:
        dest = Path(sys.argv[1])
        dest.mkdir(parents=True, exist_ok=True)
        for f in files:
            (dest / f).write_text(inline((OUT / f).read_text()))
        print("previews in", dest)
