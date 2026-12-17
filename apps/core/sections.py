"""Counts for the tabs at the top of the Cloud and Servers pages (the menu badges come from context_processors)."""

from apps.findings.models import FindingStatus


def cloud_section(user):
    from apps.applications.selectors import visible_cloud_accounts
    from apps.findings.selectors import visible_cloud_findings

    return {
        "findings": visible_cloud_findings(user).filter(status=FindingStatus.OPEN).count(),
        "accounts": visible_cloud_accounts(user).count(),
    }


def server_section(user):
    from apps.findings.selectors import visible_server_findings
    from apps.inventory.selectors import visible_servers

    return {
        "findings": visible_server_findings(user).filter(status=FindingStatus.OPEN).count(),
        "servers": visible_servers(user).count(),
    }
