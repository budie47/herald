import django.db.models.deletion
from django.db import migrations, models

ALL_SCOPES = ["applications:read", "contacts:read", "findings:read", "servers:read"]


def give_tokens_service_accounts(apps, schema_editor):
    """Tokens made before Phase 6 belong to nobody: give each a service account of its own, with every scope."""
    ServiceAccount = apps.get_model("api", "ServiceAccount")
    ApiToken = apps.get_model("api", "ApiToken")
    for token in ApiToken.objects.filter(service_account__isnull=True):
        name, n = token.name, 1
        while ServiceAccount.objects.filter(name=name).exists():
            n += 1
            name = f"{token.name} ({n})"
        account = ServiceAccount.objects.create(name=name, created_by_id=token.created_by_id)
        token.service_account = account
        token.scopes = ALL_SCOPES
        token.save(update_fields=["service_account", "scopes"])
    # Fire the deferred foreign key checks now, so the column can be made required in this transaction.
    schema_editor.execute("SET CONSTRAINTS ALL IMMEDIATE")


class Migration(migrations.Migration):
    dependencies = [("api", "0002_api_v1")]

    operations = [
        migrations.RunPython(give_tokens_service_accounts, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="apitoken",
            name="service_account",
            field=models.ForeignKey(
                on_delete=django.db.models.deletion.CASCADE, related_name="tokens", to="api.serviceaccount"
            ),
        ),
    ]
