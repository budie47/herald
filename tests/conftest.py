import pytest
from django.test import Client
from procrastinate import testing
from procrastinate.contrib.django import app as procrastinate_app

from apps.accounts.models import User
from apps.accounts.roles import Role
from apps.core.models import SiteSettings

PASSWORD = "Correct-Horse-Battery-9"


@pytest.fixture(autouse=True)
def jobs():
    """Jobs are queued in memory. Tests check what was queued and call the task functions directly."""
    connector = testing.InMemoryConnector()
    with procrastinate_app.replace_connector(connector):
        yield connector


def queued(connector, task_suffix):
    return [job for job in connector.jobs.values() if job["task_name"].endswith(task_suffix)]


def make_user(role=Role.USER, email=None, password=PASSWORD, **fields):
    email = email or f"{role}-{User.objects.count() + 1}@example.com"
    return User.objects.create_user(email=email, password=password, role=role, **fields)


@pytest.fixture
def superadmin(db):
    return make_user(Role.SUPERADMIN, "root@example.com")


@pytest.fixture
def administrator(db):
    return make_user(Role.ADMINISTRATOR, "admin@example.com")


@pytest.fixture
def operation(db):
    return make_user(Role.OPERATION, "ops@example.com")


@pytest.fixture
def plain_user(db):
    return make_user(Role.USER, "user@example.com")


def signed_in(user):
    client = Client()
    client.force_login(user)
    return client


@pytest.fixture
def smtp(db):
    site = SiteSettings.load()
    site.smtp_host = "smtp.example.com"
    site.smtp_port = 587
    site.smtp_sender = "herald@example.com"
    site.save()
    return site


@pytest.fixture(autouse=True)
def upload_dir(settings, tmp_path):
    settings.MEDIA_ROOT = tmp_path / "uploads"
