def herald(request):
    user = getattr(request, "user", None)
    if not (user and user.is_authenticated and user.can_view_all):
        return {}
    extra = {}
    if user.is_admin:
        from vulns.dispositions import pending_count

        extra["pending_dispositions"] = pending_count()
    from servers.assignment import needs_assignment as servers_needing_assignment
    from servers.models import ServerImport
    from vulns.assignment import needs_assignment
    from vulns.batches import active_bulk_batch
    from vulns.models import ImportRun

    return {
        "draft_import": ImportRun.objects.filter(status=ImportRun.DRAFT).first(),
        "draft_server_import": ServerImport.objects.filter(status=ServerImport.DRAFT).first(),
        "unassigned_accounts": needs_assignment().count(),
        "unassigned_servers": servers_needing_assignment().count(),
        "active_bulk_batch": active_bulk_batch(),
        **extra,
    }
