"""False positives and risk acceptances, for other systems: what is not counted, why and until when."""

from datetime import date, datetime

from ninja import Field, Query, Schema

from apps.dispositions import services
from apps.dispositions.models import Disposition

from .common import PageParams, ScopedRouter, SyncFilter, caller, is_token, keyset, page_of, requires
from .errors import ERRORS, not_found
from .models import Scope

router = ScopedRouter(tags=["false positives and risk acceptances"])


class DispositionOut(Schema):
    id: int
    kind: str = Field(description="'false_positive' or 'risk_accepted'")
    status: str = Field(description="pending, approved, rejected, withdrawn, revoked, expired or cleared")
    source: str = Field(description="'cloud' or 'server'")
    scope: str = Field(
        description="'findings' (only those asked about), 'app' (a QID/CVE on one app) or 'everywhere'"
    )
    key: str = Field(description="The QID-<n> or CVE a wider scope matches; empty when the findings differ")
    title: str
    app_ids: list[str]
    reason: str
    explanation: str
    ritm: str = Field(description="The exception RITM (risk accepted)")
    review_by: date = Field(description="After this date the findings count again unless it is renewed")
    finding_count: int = Field(description="Findings it covered when asked")
    active_count: int = Field(description="Findings it stops counting now")
    requested_at: datetime
    decided_at: datetime | None
    closed_at: datetime | None
    updated_at: datetime


class DispositionFilters(SyncFilter):
    status: str = Field("", description="One status, or empty for all")
    kind: str = ""
    source: str = ""


def _visible(request):
    return Disposition.objects.all() if is_token(request) else services.visible(caller(request))


@router.get(
    "/dispositions",
    response={200: page_of(DispositionOut), **ERRORS},
    summary="False positives and risk acceptances",
    description="Approved ones stop their findings counting until review_by. Findings name theirs in `disposition`.",
)
@requires(Scope.FINDINGS)
def list_dispositions(request, filters: Query[DispositionFilters], page: Query[PageParams]):
    qs = _visible(request)
    for name in ("status", "kind", "source"):
        value = getattr(filters, name)
        if value:
            qs = qs.filter(**{name: value})
    return keyset(qs, page, filters.updated_since)


@router.get(
    "/dispositions/{int:disposition_id}",
    response={200: DispositionOut, **ERRORS},
    summary="One false positive or risk acceptance",
)
@requires(Scope.FINDINGS)
def get_disposition(request, disposition_id: int):
    found = _visible(request).filter(pk=disposition_id).first()
    if found is None:
        raise not_found(f"No false positive or risk acceptance {disposition_id}.")
    return found
