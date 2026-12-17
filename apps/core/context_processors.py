from django.db.models import Exists, OuterRef


def nav_counts(request):
    """Menu badges for staff who can fix them: cloud accounts that need an App ID (their open findings have no App
    ID of their own, so they reach nobody), Qualys hosts not matched to CMDB, and CMDB servers without an App ID that
    have open findings."""
    user = getattr(request, "user", None)
    if user is None or not user.is_authenticated:
        return {}
    from apps.applications.models import CloudAccount
    from apps.findings.models import CloudFinding, FindingStatus, QualysHost, ServerFinding
    from apps.inventory.models import Server

    out = {}
    if user.has_capability("cloud_accounts.assign"):
        untagged = CloudFinding.objects.filter(
            account=OuterRef("pk"), status=FindingStatus.OPEN, application__isnull=True
        )
        out["nav_cloud_need_app"] = (
            CloudAccount.objects.filter(application__isnull=True).filter(Exists(untagged)).count()
        )
    if user.has_capability("servers.assign"):
        open_on_host = ServerFinding.objects.filter(host=OuterRef("pk"), status=FindingStatus.OPEN)
        open_on_server = ServerFinding.objects.filter(host__server=OuterRef("pk"), status=FindingStatus.OPEN)
        out["nav_unmatched_hosts"] = (
            QualysHost.objects.filter(server__isnull=True).filter(Exists(open_on_host)).count()
        )
        out["nav_servers_need_app"] = (
            Server.objects.filter(application__isnull=True).filter(Exists(open_on_server)).count()
        )
        out["nav_servers_attention"] = out["nav_unmatched_hosts"] + out["nav_servers_need_app"]
    return out
