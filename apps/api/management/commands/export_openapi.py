"""Write the API's OpenAPI schema to docs/api/openapi.json, the copy other teams generate clients from."""

import json
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand

from apps.api.api import api

DEFAULT_PATH = Path(settings.BASE_DIR) / "docs" / "api" / "openapi.json"


def schema_text():
    return json.dumps(api.get_openapi_schema(path_prefix="/api/v1/"), indent=2, sort_keys=True) + "\n"


class Command(BaseCommand):
    help = "Write the OpenAPI schema of API v1 to docs/api/openapi.json (or --output)."

    def add_arguments(self, parser):
        parser.add_argument("--output", default=str(DEFAULT_PATH))
        parser.add_argument("--check", action="store_true", help="Fail if the file is out of date.")

    def handle(self, *args, output, check, **options):
        path = Path(output)
        text = schema_text()
        if check:
            if not path.exists() or path.read_text() != text:
                raise SystemExit(f"{path} is out of date. Run: python manage.py export_openapi")
            self.stdout.write(f"{path} is up to date.")
            return
        path.parent.mkdir(parents=True, exist_ok=True)
        path.write_text(text)
        self.stdout.write(f"Wrote {path}.")
