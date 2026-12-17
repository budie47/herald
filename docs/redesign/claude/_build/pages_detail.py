"""The four detail pages: application, cloud account, cloud finding and server finding."""

from common import back, note, pagination, sev, sevbar, slo_cell, stat


def cloud_rows(rows, show_app=True, show_account=False, link="cloud-finding-detail.html"):
    out = []
    for f in rows:
        if f["at"] == "Container Image":
            where = f["img"].split("/", 1)[-1]
            where_sub = f["inst"]
        elif f["at"] == "Serverless":
            where, where_sub = "Serverless function", f["acct"]
        else:
            where, where_sub = f"Deployed image {f['img']}", f["inst"]
        app = (f'<a href="app-detail.html">{f["app"]}</a>' if f["app"]
               else '<span class="badge text-bg-warning">No App ID</span>')
        fix = f["fix"].replace("fixed in ", "")
        acct = f'<td data-label="Account"><a href="cloud-account-detail.html">{f["acct"]}</a><div class="cell-sub">{f["prov"]}</div></td>' if show_account else ""
        out.append(f'''<tr>
  <td class="col-check"><input class="form-check-input" type="checkbox" name="ids" value="{f["a"]}" aria-label="Select {f["a"]}"></td>
  <td data-label="Severity">{sev(f["sev"])}</td>
  <td data-label="Vulnerability"><a class="row-link" href="{link}">{f["cve"]}</a><div class="cell-sub">{f["pkg"]}</div></td>
  <td data-label="Fix"><span class="ver ver-from">{f["cur"]}</span> <i class="bi bi-arrow-right small text-body-secondary"></i> <span class="ver ver-to">{fix}</span></td>
  {f'<td data-label="App ID">{app}</td>' if show_app else ""}
  {acct}
  <td data-label="Where"><div class="cell-trunc" title="{f["img"] or where}">{where}</div><div class="cell-sub cell-trunc">{where_sub}</div></td>
  <td data-label="SLO">{slo_cell(f["slo"])}</td>
</tr>''')
    return "\n".join(out)


def cloud_table(rows, show_app=True, show_account=False):
    head_app = "<th>App ID</th>" if show_app else ""
    head_acct = "<th>Account</th>" if show_account else ""
    return f'''<div class="table-responsive"><table class="table h-table table-hover table-stack">
<thead><tr><th class="col-check"><input class="form-check-input" type="checkbox" data-check-all="ids" aria-label="Select all"></th><th>Severity</th><th>Vulnerability</th><th>Fix</th>{head_app}{head_acct}<th>Where</th><th>SLO</th></tr></thead>
<tbody>{cloud_rows(rows, show_app, show_account)}</tbody></table></div>'''


def bulk_bar():
    return ('<div class="bulk-bar" data-bulk-bar hidden><strong><span data-bulk-count>0</span> selected</strong>'
            '<button class="btn btn-light" type="button"><i class="bi bi-people me-1"></i>Hand to a team…</button>'
            '<button class="btn btn-outline-light" type="button"><i class="bi bi-shield-x me-1"></i>Mark as false positive…</button>'
            '<button class="btn btn-outline-light ms-auto" type="button"><i class="bi bi-download me-1"></i>CSV</button></div>')


def mini_filter(placeholder):
    return f'''<div class="filter-bar">
  <input class="form-control form-control-sm search" type="search" placeholder="{placeholder}" aria-label="Search">
  <select class="form-select form-select-sm" aria-label="Status"><option>Open</option><option>Remediated</option><option>Any status</option></select>
  <select class="form-select form-select-sm" aria-label="Severity"><option>Any severity</option><option>Critical</option><option>High</option><option>Medium</option><option>Low</option></select>
  <button class="btn btn-sm btn-dark" type="button">Filter</button>
</div>'''


# --- Application ---------------------------------------------------------------------------------------------------

def app_detail(data):
    rows = data["app"]
    servers = "".join(f'''<tr><td data-label="Name"><a class="row-link" href="#">{n}</a></td><td data-label="Environment">{env}</td>
<td data-label="OS">{os}</td><td data-label="IP" class="font-monospace small">{", ".join(ips)}</td>
<td data-label="Open findings" class="num">0</td><td data-label="Status"><span class="h-chip chip-ok">Operational</span></td></tr>''' for n, env, os, ips in data["app_srv"])
    contacts = [
        ("Support team", [("app10001.support@example.com", "APP10001 support", None)]),
        ("Application owner", [("app10001.owner@example.com", "APP10001 owner", None)]),
        ("Technical contact", [("technical.owner@example.com", "", "Salus")]),
        ("Group contact", [("portal.operations@example.com", "", "Salus")]),
        ("Financial contact", [("finance.owner@example.com", "", "Salus")]),
        ("Also notify (cc)", [("app10001.cc@example.com", "APP10001 other", None)]),
    ]
    contact_html = []
    for role, people in contacts:
        contact_html.append(f'<div class="contact-role">{role}</div>')
        for email, name, src in people:
            initials = (name or email)[:2].upper()
            contact_html.append(f'''<div class="contact"><span class="avatar avatar-sm avatar-muted">{initials}</span>
  <div class="contact-main"><div class="contact-email" title="{email}">{email}</div>{f'<div class="contact-name">{name}</div>' if name else ""}</div>
  {f'<span class="badge text-bg-light border" title="From the Salus report">{src}</span>' if src else ""}
  <button class="btn btn-sm btn-link text-danger p-0 remove" type="button" aria-label="Remove {email}"><i class="bi bi-x-lg"></i></button></div>''')
    history = [
        ("16 Dec 2026 21:38", "Contact added", "Also notify: app10001.cc@example.com"),
        ("16 Dec 2026 21:38", "Contact added", "Application owner: app10001.owner@example.com"),
        ("16 Dec 2026 21:38", "Contact added", "Support team: app10001.support@example.com"),
    ]
    hist = "".join(f'<li class="timeline-item"><div class="timeline-when">{w} · qa.admin@example.com</div><div class="timeline-what">{a}</div><div class="small">{x}</div></li>' for w, a, x in history)

    return f'''
{back("Applications", "applications.html")}
<div class="page-head">
  <div>
    <h1 class="page-title"><span class="title-id">APP10001</span><span class="title-name">Sample Document Portal</span></h1>
    <div class="page-sub"><span><i class="bi bi-database me-1"></i>From Salus</span><span><i class="bi bi-person-lines-fill me-1"></i>Contacts managed in Herald</span><span>Portfolio: Operations</span><span>Data: Public</span></div>
  </div>
  <div class="page-actions">
    <button class="btn btn-primary btn-sm" type="button"><i class="bi bi-envelope me-1"></i>Send a reminder</button>
    <a class="btn btn-outline-secondary btn-sm" href="#"><i class="bi bi-pencil me-1"></i>Edit</a>
    <div class="dropdown"><button class="btn btn-outline-secondary btn-sm" data-bs-toggle="dropdown" aria-label="More actions"><i class="bi bi-three-dots"></i></button>
      <ul class="dropdown-menu dropdown-menu-end"><li><a class="dropdown-item" href="#"><i class="bi bi-download me-2"></i>Download findings as CSV</a></li><li><hr class="dropdown-divider"></li><li><a class="dropdown-item text-danger" href="#"><i class="bi bi-trash me-2"></i>Delete application</a></li></ul></div>
  </div>
</div>
{note("The header says what the application is in one line. The main action (email the team) is the primary button; Delete moves into the ⋯ menu so it can't be hit by accident. The four numbers below are the old app's Summary card, as tiles.")}
<div class="stat-strip">
  {stat("Open findings", 8, "8 cloud · 0 server", href="#findings")}
  {stat("Critical or High", 8, sevbar([("Critical", 0), ("High", 8), ("Medium", 0), ("Low", 0)]), "bad")}
  {stat("Past SLO", 0, "4 due in the next 7 days", "good")}
  {stat("Remediated", 0, "in the last 30 days")}
  <div class="card stat-card"><div class="stat-label">Follow-up</div><div class="fw-semibold mt-1"><span class="h-chip chip-warn"><i class="bi bi-hourglass-split"></i>Waiting for the team</span></div><div class="stat-note mt-1">Since 16 Dec 2026 · 2 reminders sent</div></div>
</div>

<div class="row g-3">
  <div class="col-lg-8">
    <div class="card" id="findings">
      <div class="card-header pb-0 border-0">
        <ul class="nav nav-underline section-tabs mb-0" role="tablist">
          <li class="nav-item"><button class="nav-link active" data-bs-toggle="tab" data-bs-target="#tab-cloud" type="button" role="tab">Cloud findings<span class="tab-count">8</span></button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tab-server" type="button" role="tab">Server findings<span class="tab-count">0</span></button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tab-servers" type="button" role="tab">Servers<span class="tab-count">6</span></button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tab-accounts" type="button" role="tab">Cloud accounts<span class="tab-count">1</span></button></li>
          <li class="nav-item"><button class="nav-link" data-bs-toggle="tab" data-bs-target="#tab-history" type="button" role="tab">History</button></li>
        </ul>
      </div>
      <div class="tab-content">
        <div class="tab-pane fade show active" id="tab-cloud" role="tabpanel">
          {mini_filter("CVE, package or asset")}
          {bulk_bar()}
          {cloud_table(rows, show_app=False)}
          <div class="list-foot"><span>8 open cloud findings</span><a href="cloud-findings.html">Open them in Cloud findings <i class="bi bi-arrow-right"></i></a></div>
        </div>
        <div class="tab-pane fade" id="tab-server" role="tabpanel"><div class="empty"><i class="bi bi-check2-circle"></i><div class="empty-title">No open server findings</div><div class="small">None of this application's 6 servers has an open Qualys finding.</div></div></div>
        <div class="tab-pane fade" id="tab-servers" role="tabpanel"><div class="table-responsive"><table class="table h-table table-stack">
          <thead><tr><th>Name</th><th>Environment</th><th>OS</th><th>IP</th><th class="num">Open findings</th><th>Status</th></tr></thead><tbody>{servers}</tbody></table></div></div>
        <div class="tab-pane fade" id="tab-accounts" role="tabpanel"><div class="table-responsive"><table class="table h-table table-stack">
          <thead><tr><th>Provider</th><th>Account</th><th>Environment</th><th>Linked by</th><th class="num">Open for this app</th></tr></thead>
          <tbody><tr><td data-label="Provider"><i class="bi bi-amazon me-1"></i>AWS</td><td data-label="Account"><a class="row-link" href="cloud-account-detail.html">demo-svc-aws-prd-0000101</a><div class="cell-sub font-monospace">111122223333</div></td><td data-label="Environment">PRD</td><td data-label="Linked by"><span class="badge text-bg-primary">Assigned</span></td><td data-label="Open" class="num">8</td></tr></tbody></table></div></div>
        <div class="tab-pane fade p-3" id="tab-history" role="tabpanel"><ul class="timeline">{hist}</ul></div>
      </div>
    </div>
    {note("Findings live on the application page again, as in the old app, instead of counts that link away. Each tab is the same row partial as the list page (htmx-loaded with ?app_id=APP10001), so there is one table design everywhere. History moves into a tab because it is rarely read.")}
  </div>

  <div class="col-lg-4">
    <div class="side-sticky d-flex flex-column gap-3">
      <div class="card">
        <div class="card-header d-flex justify-content-between align-items-center"><h2 class="card-title-sm">Notifications</h2><a class="card-link-sm" href="notifications.html">All emails</a></div>
        <div class="card-body">
          <div class="notify-row">
            <div class="d-flex justify-content-between align-items-start gap-2"><div class="fw-semibold"><i class="bi bi-cloud me-1"></i>Cloud findings</div><span class="h-chip chip-warn">Waiting</span></div>
            <div class="small text-body-secondary mt-1">First emailed 16 Dec 2026 · 2 reminders · open 8 → 7</div>
            <div class="small mt-1">To <strong>app10001.support@example.com</strong>, cc app10001.cc@example.com</div>
            <details class="mt-2"><summary class="small text-primary">Send a reminder…</summary>
              <textarea class="form-control form-control-sm mt-2" rows="2" placeholder="Message for the team (optional)" aria-label="Message"></textarea>
              <button class="btn btn-sm btn-primary mt-2" type="button">Send reminder</button></details>
          </div>
          <div class="notify-row">
            <div class="d-flex justify-content-between"><div class="fw-semibold"><i class="bi bi-hdd-rack me-1"></i>Server findings</div><span class="h-chip chip-plain">Not notified</span></div>
            <div class="small text-body-secondary mt-1">Nothing open to send.</div>
          </div>
        </div>
      </div>
      <div class="card">
        <div class="card-header d-flex justify-content-between align-items-center"><h2 class="card-title-sm">Contacts <span class="fw-normal">· 6</span></h2>
          <button class="btn btn-sm btn-outline-primary py-0" type="button" data-bs-toggle="collapse" data-bs-target="#add-contact"><i class="bi bi-person-plus me-1"></i>Add</button></div>
        <div class="card-body">
          <form class="collapse mb-3" id="add-contact"><div class="d-grid gap-2">
            <select class="form-select form-select-sm" aria-label="Role"><option>Support team</option><option>Application owner</option><option>Technical contact</option><option>Business contact</option><option>CMS contact</option><option>Group contact</option><option>Financial contact</option><option>Also notify</option></select>
            <input class="form-control form-control-sm" type="email" placeholder="Email" aria-label="Email"><input class="form-control form-control-sm" placeholder="Name (optional)" aria-label="Name">
            <button class="btn btn-sm btn-primary" type="button">Add contact</button></div></form>
          {"".join(contact_html)}
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Details</h2></div>
        <div class="card-body"><dl class="kv">
          <dt>Business service</dt><dd>—</dd><dt>Portfolio</dt><dd>Operations</dd><dt>Service area</dt><dd>Example Technology</dd>
          <dt>Data classification</dt><dd>Public</dd><dt>Source</dt><dd>Salus</dd><dt>Notes</dt><dd>—</dd></dl></div>
      </div>
    </div>
  </div>
</div>'''


# --- Cloud account --------------------------------------------------------------------------------------------------

def account_detail(data):
    return f'''
{back("Cloud accounts", "cloud-accounts.html")}
<div class="page-head">
  <div>
    <h1 class="page-title"><i class="bi bi-microsoft text-primary"></i>sub-analytics-prod <span class="badge text-bg-warning fs-6">No App ID</span></h1>
    <div class="page-sub"><span>Azure subscription</span><span class="font-monospace" id="acct-id">7c1e9a52-3b44-4d10-9f6e-1a2b3c4d5e03</span><button class="copy-btn" type="button" data-copy-target="#acct-id" aria-label="Copy account ID"><i class="bi bi-copy"></i></button><span>Added 16 Dec 2026 from Salus</span></div>
  </div>
  <div class="page-actions"><a class="btn btn-outline-secondary btn-sm" href="#"><i class="bi bi-pencil me-1"></i>Edit</a></div>
</div>
<div class="stat-strip">
  {stat("Open findings", 33, sevbar([("Critical", 4), ("High", 10), ("Medium", 12), ("Low", 7)]), href="#findings")}
  {stat("Past SLO", 22, "67% of open", "bad")}
  {stat("Rely on this account's App ID", 0, "all 33 carry their own App ID", "good")}
  {stat("Remediated", 11, "since first import", "good")}
</div>
<div class="row g-3">
  <div class="col-lg-4 order-lg-2">
    <div class="side-sticky d-flex flex-column gap-3">
      <div class="card assign-card">
        <div class="card-header"><h2 class="card-title-sm">App ID</h2></div>
        <div class="card-body">
          <p class="small mb-2">This account has no App ID. Findings here that have <em>no App ID of their own</em> would reach nobody. Right now that is <strong>0 of 33</strong>.</p>
          <div class="suggest mb-2"><i class="bi bi-lightbulb text-primary"></i><span class="flex-grow-1">All 33 open findings say <strong>APP-1004</strong>.</span><button class="btn btn-sm btn-primary py-0" type="button">Use it</button></div>
          <label class="form-label small fw-semibold mb-1" for="app-id">Or pick an App ID</label>
          <div class="input-group input-group-sm"><span class="input-group-text"><i class="bi bi-search"></i></span><input class="form-control" id="app-id" placeholder="Start typing an App ID or name"></div>
          <button class="btn btn-primary btn-sm mt-2 w-100" type="button">Save App ID</button>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Open findings by App ID</h2></div>
        <div class="card-body">
          <div class="breakdown-row"><a href="app-detail.html">APP-1004</a><div class="breakdown-bar"><span data-width="100"></span></div><span class="num">33</span></div>
          <div class="breakdown-row"><span class="text-body-secondary">No App ID</span><div class="breakdown-bar"><span data-width="0"></span></div><span class="num">0</span></div>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Account details</h2></div>
        <div class="card-body"><dl class="kv">
          <dt>Provider</dt><dd>Azure</dd><dt>Environment</dt><dd>—</dd><dt>CMS</dt><dd>Sample CMS</dd><dt>Participating firm</dt><dd>Example Firm</dd>
          <dt>CSB ID</dt><dd>CSB-100257</dd><dt>Country</dt><dd>MY</dd><dt>Function</dt><dd>Technology</dd><dt>Notes</dt><dd>—</dd></dl></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">App ID history</h2></div>
        <div class="card-body"><ul class="timeline"><li class="timeline-item is-muted"><div class="timeline-when">16 Dec 2026</div><div class="timeline-what">Added from Salus import 18</div><div class="small text-body-secondary">Never assigned an App ID.</div></li></ul></div>
      </div>
    </div>
  </div>
  <div class="col-lg-8 order-lg-1">
    {note("Today this page says only “No App ID … won't reach anyone”, whether that is true or not. Here every open finding already carries APP-1004, so the page says so (0 of 33 rely on the account) and offers APP-1004 as a one-click answer. On an account like legacy-batch (22 of 22 with no App ID) the same card reads as urgent. The breakdown and timeline come from the old app.")}
    <div class="card" id="findings">
      <div class="card-header d-flex justify-content-between align-items-center"><h2 class="card-title-sm">Findings in this account</h2><a class="card-link-sm" href="cloud-findings.html">Open in Cloud findings <i class="bi bi-arrow-right"></i></a></div>
      {mini_filter("CVE, package, image or Alert ID")}
      {bulk_bar()}
      {cloud_table(data["acct"])}
      {pagination("Showing 1–10 of 33 open", 4)}
    </div>
  </div>
</div>'''


# --- Cloud finding --------------------------------------------------------------------------------------------------

def cloud_finding():
    return f'''
{back("Cloud findings", "cloud-findings.html")}
<div class="page-head">
  <div>
    <h1 class="page-title">{sev("Critical", "sev-lg")}<span>CVE-2022-10323</span><a class="fs-6" href="#" title="Open on nvd.nist.gov" aria-label="Open on NVD"><i class="bi bi-box-arrow-up-right"></i></a></h1>
    <div class="page-sub"><span><i class="bi bi-box-seam me-1"></i><span class="font-monospace">glibc</span> in a container image</span><span>Alert <span class="font-monospace" id="alert-id">ALR-100103</span><button class="copy-btn" type="button" data-copy-target="#alert-id" aria-label="Copy alert ID"><i class="bi bi-copy"></i></button></span></div>
    <div class="status-row">
      <span class="h-chip chip-open"><i class="bi bi-circle-fill small"></i>Open · 14 days</span>
      <span class="h-chip chip-warn"><i class="bi bi-alarm"></i>SLO due tomorrow, 17 Dec 2026</span>
      <span class="h-chip"><i class="bi bi-check2"></i>Counted</span>
    </div>
  </div>
  <div class="page-actions">
    <button class="btn btn-outline-secondary btn-sm" type="button"><i class="bi bi-people me-1"></i>Hand to a team…</button>
    <button class="btn btn-outline-secondary btn-sm" type="button"><i class="bi bi-shield-x me-1"></i>Mark as false positive…</button>
  </div>
</div>
<div class="card facts">
  <div class="fact"><div class="fact-label">Application</div><div class="fact-value"><a href="app-detail.html">APP-1001</a> Payments</div><div class="fact-note">From the App ID on the Salus alert</div></div>
  <div class="fact"><div class="fact-label">Who fixes it</div><div class="fact-value">The application team</div><div class="fact-note">No resolver team</div></div>
  <div class="fact"><div class="fact-label">Cloud account</div><div class="fact-value"><a href="cloud-account-detail.html">sub-payments-dr</a></div><div class="fact-note">Azure · …1a2b3c4d5e01</div></div>
  <div class="fact"><div class="fact-label">Same asset</div><div class="fact-value"><a href="cloud-findings.html">7 other open findings</a></div><div class="fact-note">on sub-payments-dr-asset-3</div></div>
</div>
<div class="row g-3">
  <div class="col-lg-8">
    <div class="card mb-3">
      <div class="card-header"><h2 class="card-title-sm">The fix</h2></div>
      <div class="card-body">
        <div class="fix-box"><span class="fix-pkg">glibc</span><span class="fix-ver from">2.35</span><i class="bi bi-arrow-right fs-5 text-body-secondary"></i><span class="fix-ver to">2.35-0ubuntu3.6</span></div>
        <div class="small text-body-secondary mt-2">Package path <span class="font-monospace">/usr/lib/glibc</span> · added by image layer <span class="font-monospace">RUN install glibc</span></div>
      </div>
    </div>
    <div class="card mb-3">
      <div class="card-header"><h2 class="card-title-sm">Vulnerability</h2></div>
      <div class="card-body prose">
        <p>Sample finding: a flaw in glibc could allow a remote attacker to affect availability.</p>
        <a class="btn btn-sm btn-outline-secondary" href="#"><i class="bi bi-box-arrow-up-right me-1"></i>CVE-2022-10323 on nvd.nist.gov</a>
      </div>
    </div>
    <div class="card">
      <div class="card-header"><h2 class="card-title-sm">Where it runs</h2></div>
      <div class="card-body">
        <div class="kv-group"><div class="kv-heading"><i class="bi bi-box-seam"></i>Image</div><dl class="kv">
          <dt>Image</dt><dd class="font-monospace small">registry.example.com/sub-payments-dr/service-3:1.3</dd>
          <dt>Registry</dt><dd>registry.example.com</dd><dt>Repository</dt><dd>sub-payments-dr/service-3</dd>
          <dt>Layer</dt><dd><span class="font-monospace small">sha256:a43dede7a5c8e5c5</span><pre class="code-block mt-1">RUN install glibc</pre></dd>
          <dt>Operating system</dt><dd>Ubuntu 22.04 <span class="h-chip chip-warn ms-1">End of life 1 Apr 2027</span></dd></dl></div>
        <div class="kv-group"><div class="kv-heading"><i class="bi bi-diagram-3"></i>Runtime</div><dl class="kv">
          <dt>Asset type</dt><dd>Container Image</dd><dt>Asset ID</dt><dd class="font-monospace small">sub-payments-dr-asset-3</dd>
          <dt>Cluster</dt><dd>sub-payments-dr-cluster</dd><dt>Instance</dt><dd>sub-payments-dr-pod-3</dd><dt>Environment</dt><dd>—</dd></dl></div>
      </div>
    </div>
  </div>
  <div class="col-lg-4">
    <div class="side-sticky d-flex flex-column gap-3">
      {note("Facts that decide what happens next (whose it is, who fixes it, how urgent) sit in one strip at the top. Actions are buttons in the header that open the existing forms in a modal, instead of three always-open forms in the left column.")}
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Timeline</h2></div>
        <div class="card-body"><ul class="timeline">
          <li class="timeline-item is-bad"><div class="timeline-when">2 Dec 2026 · import 18</div><div class="timeline-what">First seen by Salus</div></li>
          <li class="timeline-item"><div class="timeline-when">2 Dec 2026 · import 18</div><div class="timeline-what">Last seen</div><div class="small text-body-secondary">Still listed in the latest Salus report</div></li>
          <li class="timeline-item is-future"><div class="timeline-when">17 Dec 2026 · tomorrow</div><div class="timeline-what">SLO date</div><div class="small text-body-secondary">Set by Salus</div></li>
        </ul></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">False positive or risk accepted</h2></div>
        <div class="card-body small"><p class="mb-2"><i class="bi bi-check2 text-success me-1"></i>Counted in emails, SLO figures and dashboards.</p>
          <button class="btn btn-sm btn-outline-secondary" type="button">Ask to mark it…</button></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Who fixes it</h2></div>
        <div class="card-body small"><p class="mb-2">The application team, APP-1001. No routing rule matches.</p>
          <button class="btn btn-sm btn-outline-secondary" type="button">Hand to a resolver team…</button></div>
      </div>
    </div>
  </div>
</div>'''


# --- Server finding -------------------------------------------------------------------------------------------------

def server_finding():
    return f'''
{back("Server findings", "server-findings.html")}
<div class="page-head">
  <div>
    <h1 class="page-title">{sev("High", "sev-lg")}<span>Notepad++ Updater Hijacking Vulnerability</span></h1>
    <div class="page-sub"><span>QID <span class="font-monospace" id="qid">386313</span><button class="copy-btn" type="button" data-copy-target="#qid" aria-label="Copy QID"><i class="bi bi-copy"></i></button></span><span>Confirmed</span><span>Category: Local</span><span>on <a href="#">DEMO-HOST-0002</a></span></div>
    <div class="status-row">
      <span class="h-chip chip-open"><i class="bi bi-circle-fill small"></i>Open · 1 day</span>
      <span class="h-chip chip-danger"><i class="bi bi-exclamation-octagon"></i>CISA known exploited</span>
      <span class="h-chip"><i class="bi bi-alarm"></i>SLO 14 Jan 2027 · 29 days left</span>
      <span class="h-chip"><i class="bi bi-check2"></i>Counted</span>
    </div>
  </div>
  <div class="page-actions">
    <button class="btn btn-outline-secondary btn-sm" type="button"><i class="bi bi-people me-1"></i>Hand to a team…</button>
    <button class="btn btn-outline-secondary btn-sm" type="button"><i class="bi bi-shield-x me-1"></i>Mark as false positive…</button>
  </div>
</div>
<div class="card facts">
  <div class="fact"><div class="fact-label">Server</div><div class="fact-value"><a href="#">DEMO-HOST-0002</a> <span class="badge text-bg-secondary">Retired</span></div><div class="fact-note">Qualys host DEMO-SERVER-002, matched by IPv4</div></div>
  <div class="fact"><div class="fact-label">Application</div><div class="fact-value"><a href="app-detail.html">APP-DEMO-0001</a></div><div class="fact-note">From the CMDB server</div></div>
  <div class="fact"><div class="fact-label">Who fixes it</div><div class="fact-value">The application team</div><div class="fact-note">Handed back 16 Dec 2026</div></div>
  <div class="fact"><div class="fact-label">Qualys risk</div><div class="fact-value">QDS 95 · TruRisk 537</div><div class="fact-note">Detected 11 times</div></div>
</div>
<div class="callout callout-warn mb-3"><div class="callout-title"><i class="bi bi-exclamation-triangle me-1"></i>CMDB says this server is retired</div>Qualys still detected this finding on 16 Dec 2026 12:43. Either the server is still running, or it should be removed from Qualys.</div>
<div class="row g-3">
  <div class="col-lg-8">
    <div class="card mb-3">
      <div class="card-header"><h2 class="card-title-sm">Threat</h2></div>
      <div class="card-body prose"><p>Successful exploitation of this vulnerability could lead to a security breach or affect integrity, availability and confidentiality.</p>
        <div class="tag-list mt-2"><span class="tag">Easy Exploit</span><span class="tag">Public Exploit</span><span class="tag tag-danger">CISA Known Exploited Vulnerabilities</span></div></div>
    </div>
    <div class="card mb-3">
      <div class="card-header"><h2 class="card-title-sm">Solution</h2></div>
      <div class="card-body prose"><p>For more information regarding these vulnerabilities, please refer to Notepad++.</p>
        <a class="btn btn-sm btn-outline-secondary" href="#"><i class="bi bi-box-arrow-up-right me-1"></i>notepad-plus-plus.org/downloads</a>
        <dl class="kv mt-3"><dt>Patch released</dt><dd>9 Dec 2025 <span class="text-body-secondary">(a year before Qualys first found it)</span></dd><dt>Published</dt><dd>14 Jan 2026</dd></dl></div>
    </div>
    <div class="card">
      <div class="card-header d-flex justify-content-between align-items-center"><h2 class="card-title-sm">What Qualys found</h2><button class="btn btn-sm btn-link p-0" type="button" data-copy-target="#results"><i class="bi bi-copy me-1"></i>Copy</button></div>
      <div class="card-body"><pre class="code-block" id="results">C:\\Program Files\\Notepad++\\notepad++.exe  Version is  8.6.5.0
%ProgramFiles%\\Notepad++\\notepad++.exe  Version is  8.6.5.0</pre></div>
    </div>
    {note("Threat, Solution and Results each get their own card, read top to bottom in the order someone fixing it needs them. The Solution's URL, which Qualys buries in brackets in the text, becomes a button. Threat indicators become tags, with CISA KEV in red. The callout appears only when the CMDB status and Qualys disagree.")}
  </div>
  <div class="col-lg-4">
    <div class="side-sticky d-flex flex-column gap-3">
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Detection timeline</h2></div>
        <div class="card-body"><ul class="timeline">
          <li class="timeline-item is-bad"><div class="timeline-when">15 Dec 2026 00:52</div><div class="timeline-what">First detected</div></li>
          <li class="timeline-item"><div class="timeline-when">16 Dec 2026 12:43 · import 5</div><div class="timeline-what">Last detected</div><div class="small text-body-secondary">11 detections · Qualys status ACTIVE</div></li>
          <li class="timeline-item is-future"><div class="timeline-when">14 Jan 2027 · in 29 days</div><div class="timeline-what">SLO due</div><div class="small text-body-secondary">High: 30 days after first detected</div></li>
        </ul></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Who fixes it</h2></div>
        <div class="card-body">
          <p class="small mb-2">The application team, APP-DEMO-0001.</p>
          <ul class="timeline">
            <li class="timeline-item is-muted"><div class="timeline-when">16 Dec 2026 22:55 · qa.admin@example.com</div><div class="timeline-what">QA Infra Team → Application team</div><div class="small text-body-secondary">Team QA Infra Team was deleted.</div></li>
            <li class="timeline-item is-muted"><div class="timeline-when">16 Dec 2026 22:51 · qa.admin@example.com</div><div class="timeline-what">Application team → QA Infra Team</div><a class="small" href="#">Make a server rule</a></li>
          </ul>
          <button class="btn btn-sm btn-outline-secondary mt-2" type="button">Hand to a resolver team…</button>
        </div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">Qualys host</h2></div>
        <div class="card-body"><dl class="kv">
          <dt>Host</dt><dd>DEMO-SERVER-002 <span class="text-body-secondary">(900000002)</span></dd>
          <dt>IP</dt><dd class="font-monospace small">192.0.2.11<br>2001:db8::10</dd>
          <dt>OS</dt><dd>Microsoft Windows Server 2019 Datacenter 10.0.17763 64-bit Build 17763 UBR 9625</dd>
          <dt>Ports</dt><dd>—</dd><dt>Ignored in Qualys</dt><dd>No</dd></dl></div>
      </div>
      <div class="card">
        <div class="card-header"><h2 class="card-title-sm">False positive or risk accepted</h2></div>
        <div class="card-body small"><p class="mb-2"><i class="bi bi-check2 text-success me-1"></i>Counted. An earlier risk acceptance (#3) was rejected.</p>
          <button class="btn btn-sm btn-outline-secondary" type="button">Ask to mark it…</button></div>
      </div>
    </div>
  </div>
</div>'''
