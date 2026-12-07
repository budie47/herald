from django.test import TestCase

from .models import Role, User


class SettingsUsersTests(TestCase):
    def setUp(self):
        Role.ensure_defaults()
        self.boss = User.objects.create_superuser("boss@example.com", "pw-Example-123", full_name="Boss")
        self.admin_role = Role.objects.get(key=Role.ADMINISTRATOR)
        self.ops = Role.objects.get(key=Role.OPERATION)
        self.user_role = Role.objects.get(key=Role.USER)
        User.objects.create_user("ana@example.com", "pw-Example-123", full_name="Ana Lim", role=self.ops)
        User.objects.create_user("ben@example.com", "pw-Example-123", role=self.user_role, must_change_password=True)
        User.objects.create_user("cat@example.com", "pw-Example-123", role=self.user_role, is_active=False)
        User.objects.create_user("dan@example.com", "pw-Example-123")
        self.client.force_login(self.boss)

    def emails(self, url):
        return [u.email for u in self.client.get(url).context["page"]]

    def test_search_and_filters(self):
        self.assertEqual(len(self.emails("/settings/users/")), 5)
        self.assertEqual(self.emails("/settings/users/?q=lim"), ["ana@example.com"])
        self.assertEqual(self.emails("/settings/users/?role=user"), ["ben@example.com", "cat@example.com"])
        self.assertEqual(self.emails("/settings/users/?role=superadmin"), ["boss@example.com"])
        self.assertEqual(self.emails("/settings/users/?role=none"), ["boss@example.com", "dan@example.com"])
        self.assertEqual(self.emails("/settings/users/?status=password"), ["ben@example.com"])
        self.assertEqual(self.emails("/settings/users/?status=disabled"), ["cat@example.com"])
        page = self.client.get("/settings/users/?role=user&status=disabled")
        self.assertEqual(page.context["status_all"], 2)  # status counts follow the role filter
        self.assertEqual(dict((k, n) for k, _, n in page.context["statuses"]), {"active": 0, "password": 1, "disabled": 1})
        self.assertContains(self.client.get("/settings/users/?q=nobody"), "No users match these filters")

    def test_create_with_role_card(self):
        page = self.client.get("/settings/users/new/")
        self.assertContains(page, f'type="radio" name="role" value="{self.ops.pk}"')
        self.assertContains(page, "data-pw-generate")
        data = {"email": "Eve@Example.com", "full_name": "Eve", "role": self.ops.pk, "temporary_password": "Xq7!rT9#mK2p"}
        self.assertRedirects(self.client.post("/settings/users/new/", data), "/settings/users/")
        eve = User.objects.get(email="eve@example.com")
        self.assertEqual(eve.role, self.ops)
        self.assertTrue(eve.must_change_password)
        missing_role = self.client.post("/settings/users/new/", {**data, "email": "fay@example.com", "role": ""})
        self.assertContains(missing_role, "This field is required")

    def test_edit_keeps_role_checked_and_saves(self):
        ana = User.objects.get(email="ana@example.com")
        page = self.client.get(f"/settings/users/{ana.pk}/")
        self.assertContains(page, f'value="{self.ops.pk}" checked')
        self.assertContains(page, "Send reset link")
        data = {"full_name": "Ana L.", "role": self.admin_role.pk, "is_active": "on"}
        self.assertRedirects(self.client.post(f"/settings/users/{ana.pk}/", data), "/settings/users/")
        ana.refresh_from_db()
        self.assertEqual((ana.full_name, ana.role), ("Ana L.", self.admin_role))
        own = self.client.post(f"/settings/users/{self.boss.pk}/", {"full_name": "Boss"})  # no is_active: turning self off
        self.assertContains(own, "You cannot deactivate your own account.")

    def test_roles_page(self):
        page = self.client.get("/settings/roles/")
        names = [c["name"] for c in page.context["columns"]]
        self.assertEqual(names, ["Superadmin", "Administrator", "Operation", "User"])
        counts = {c["key"]: c["count"] for c in page.context["columns"]}
        self.assertEqual(counts, {"superadmin": 1, "administrator": 0, "operation": 1, "user": 2})
        self.assertEqual(page.context["no_role"], 1)
        rows = dict(row for _, group in page.context["groups"] for row in group)
        self.assertEqual(rows["Add users, change roles and reset passwords"], [True, False, False, False])
        self.assertEqual(rows["Record support responses and remarks"], [True, True, True, False])
        self.assertContains(page, "?role=operation")

    def test_admin_sees_users_but_cannot_manage(self):
        admin = User.objects.create_user("adm@example.com", "pw-Example-123", role=self.admin_role)
        self.client.force_login(admin)
        page = self.client.get("/settings/users/")
        self.assertContains(page, "Only the superadmin can add users")
        self.assertNotContains(page, "Add user</a>")
        self.assertEqual(self.client.get("/settings/users/new/").status_code, 403)


class EmailSettingsPageTests(TestCase):
    def setUp(self):
        Role.ensure_defaults()
        self.client.force_login(User.objects.create_superuser("boss@example.com", "pw-Example-123"))

    def test_not_set_up_then_ready(self):
        page = self.client.get("/settings/email/")
        self.assertContains(page, "Not set up yet")
        self.assertContains(page, 'id="security-starttls" value="starttls" autocomplete="off" checked')
        data = {"host": "smtp.example.com", "port": 465, "security": "ssl", "username": "", "sender": "Herald <h@example.com>",
                "max_attachment_mb": 10, "emails_per_minute": 20, "password": "s3cret"}
        self.assertRedirects(self.client.post("/settings/email/", data), "/settings/email/")
        page = self.client.get("/settings/email/")
        self.assertContains(page, "Ready to send")
        self.assertContains(page, "smtp.example.com:465")
        self.assertContains(page, "Remove the stored password")
        self.assertContains(page, "Stored. Type a new one to replace it.")
