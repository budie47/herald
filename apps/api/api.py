"""Herald API v1. Documentation (OpenAPI / Swagger) is at /api/v1/docs for signed-in users."""

from django.contrib.auth.decorators import login_required
from ninja import NinjaAPI, Schema

from .auth import TokenAuth, UserSessionAuth
from .dashboard import router as dashboard_router
from .directory import router as directory_router
from .findings import router as findings_router
from .findings import server_router
from .models import ApiToken

api = NinjaAPI(
    title="Herald API",
    version="1",
    description="Application ownership and vulnerability data. Authenticate with `Authorization: Bearer <token>`.",
    urls_namespace="api",
    auth=[TokenAuth(), UserSessionAuth()],
    docs_decorator=login_required,
)


class HealthOut(Schema):
    status: str


class WhoAmIOut(Schema):
    kind: str
    name: str
    role: str | None = None


@api.get("/health", auth=None, response=HealthOut, tags=["system"], summary="Is the API up?")
def health(request):
    return {"status": "ok"}


@api.get("/me", response=WhoAmIOut, tags=["system"], summary="Who is calling")
def me(request):
    caller = request.auth
    if isinstance(caller, ApiToken):
        return {"kind": "token", "name": caller.name}
    return {"kind": "user", "name": caller.email, "role": caller.role}


api.add_router("/", directory_router)
api.add_router("/", findings_router)
api.add_router("/", server_router)
api.add_router("/", dashboard_router)
