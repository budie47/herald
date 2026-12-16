"""One error shape for every API failure:

    {"error": {"code": "not_found", "message": "No application with App ID APP-9.", "details": null}}

`code` is stable and meant for programs; `message` is for people and may change.
"""

import logging

from django.http import Http404
from ninja import Schema
from ninja.errors import AuthenticationError, HttpError, ValidationError

log = logging.getLogger(__name__)

CODES = {
    400: "bad_request",
    401: "unauthorized",
    403: "forbidden",
    404: "not_found",
    409: "conflict",
    422: "invalid_request",
    429: "rate_limited",
}


class ApiError(HttpError):
    def __init__(self, status_code, code, message, details=None, headers=None):
        super().__init__(status_code, message)
        self.code = code
        self.details = details
        self.headers = headers or {}


def not_found(message):
    return ApiError(404, "not_found", message)


class ErrorBody(Schema):
    code: str
    message: str
    details: list | dict | None = None


class ErrorOut(Schema):
    error: ErrorBody


# Documented on every endpoint, so generated clients know the shape.
ERRORS = {
    400: ErrorOut,
    401: ErrorOut,
    403: ErrorOut,
    404: ErrorOut,
    409: ErrorOut,
    422: ErrorOut,
    429: ErrorOut,
}


def _respond(api, request, status, code, message, details=None, headers=None):
    response = api.create_response(
        request, {"error": {"code": code, "message": message, "details": details}}, status=status
    )
    for name, value in (headers or {}).items():
        response[name] = str(value)
    return response


def install(api):
    """Replace Django Ninja's default error bodies with the shape above."""

    @api.exception_handler(ApiError)
    def api_error(request, exc):
        return _respond(api, request, exc.status_code, exc.code, exc.message, exc.details, exc.headers)

    @api.exception_handler(AuthenticationError)
    def unauthorized(request, exc):
        return _respond(
            api,
            request,
            401,
            "unauthorized",
            "Send a valid token as 'Authorization: Bearer <token>'.",
            headers={"WWW-Authenticate": 'Bearer realm="herald"'},
        )

    @api.exception_handler(HttpError)
    def http_error(request, exc):
        return _respond(api, request, exc.status_code, CODES.get(exc.status_code, "error"), exc.message)

    @api.exception_handler(Http404)
    def missing(request, exc):
        return _respond(api, request, 404, "not_found", "Not found.")

    @api.exception_handler(ValidationError)
    def invalid(request, exc):
        details = [
            {"field": ".".join(str(p) for p in e.get("loc", [])[1:]), "message": e.get("msg", "")}
            for e in exc.errors
        ]
        return _respond(api, request, 422, "invalid_request", "Some parameters are not valid.", details)

    @api.exception_handler(Exception)
    def crashed(request, exc):
        log.exception("API error on %s", request.path)
        return _respond(api, request, 500, "server_error", "Something went wrong in Herald.")
