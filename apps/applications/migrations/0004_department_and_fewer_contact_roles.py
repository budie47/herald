from django.db import migrations, models


def fold_removed_roles(apps, schema_editor):
    """Technical contacts were emailed only when an application had no Support team: there they become its Support
    team, elsewhere they go. Business, CMS and Financial contacts are deleted: nothing emailed them. So everyone who
    was emailed before still is, and nobody new is."""
    Contact = apps.get_model("applications", "Contact")
    with_support = set(Contact.objects.filter(role="support").values_list("application_id", flat=True))
    technical = Contact.objects.filter(role="technical")
    technical.exclude(application_id__in=with_support).update(role="support")
    technical.delete()
    Contact.objects.filter(role__in=["business", "cms", "financial"]).delete()


class Migration(migrations.Migration):
    dependencies = [
        ("applications", "0003_api_v1"),
    ]

    operations = [
        migrations.AddField(
            model_name="application",
            name="department",
            field=models.CharField(blank=True, max_length=200),
        ),
        migrations.RunPython(fold_removed_roles, migrations.RunPython.noop),
        migrations.AlterField(
            model_name="contact",
            name="role",
            field=models.CharField(
                choices=[
                    ("support", "Support team"),
                    ("owner", "Application owner"),
                    ("group", "Group contact"),
                    ("other", "Also notify"),
                ],
                max_length=20,
            ),
        ),
    ]
