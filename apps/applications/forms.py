import re

from django import forms
from django.core.exceptions import ValidationError
from django.core.validators import validate_email

from apps.core.forms import StyledFormMixin
from apps.core.text import EMAIL_MAX_LENGTH, one_newline

from .models import Application, ContactRole, Provider
from .selectors import find_application


def _email_list(value):
    """'a@x.com, B@x.com' -> ['a@x.com', 'b@x.com'], rejecting anything that isn't an email address."""
    emails = []
    for token in re.split(r"[;,\s]+", value or ""):
        token = token.strip().lower()
        if not token:
            continue
        try:
            validate_email(token)
        except ValidationError as exc:
            raise ValidationError(f"{token} isn't an email address.") from exc
        if len(token) > EMAIL_MAX_LENGTH:
            raise ValidationError(
                f"{token[:40]}… is too long for an email address ({len(token)} characters, "
                f"at most {EMAIL_MAX_LENGTH})."
            )
        if token not in emails:
            emails.append(token)
    return emails


class ApplicationForm(StyledFormMixin, forms.ModelForm):
    """Add or edit an application: its details, the contacts its notifications go to, and notes."""

    support_name = forms.CharField(label="Support team name", max_length=150, required=False)
    support_emails = forms.CharField(
        label="Support team email",
        required=False,
        help_text="Receives the notification emails. Separate several with commas.",
    )
    owner_name = forms.CharField(label="Application owner", max_length=150, required=False)
    owner_emails = forms.CharField(
        label="Application owner email", required=False, help_text="Receives escalations."
    )
    extra_emails = forms.CharField(
        label="Additional emails",
        required=False,
        widget=forms.Textarea(attrs={"rows": 2}),
        help_text="Also notify: copied on every email. Separate several with commas or new lines.",
    )

    CONTACT_FIELDS = ["support_name", "support_emails", "owner_name", "owner_emails", "extra_emails"]

    class Meta:
        model = Application
        fields = ["app_id", "name", "service", "department", "notes"]
        widgets = {"notes": forms.Textarea(attrs={"rows": 3})}
        help_texts = {"notes": "Internal only, never emailed."}

    def __init__(self, *args, editing=False, **kwargs):
        super().__init__(*args, **kwargs)
        if editing:
            del self.fields["app_id"]
        if self.instance.pk and not self.is_bound:
            self.initial.update(contact_initial(self.instance))

    def clean_app_id(self):
        # Checked here, so the error is on the App ID box. The database constraint would say it at the top.
        app_id = self.cleaned_data["app_id"].strip()
        other = find_application(app_id)
        if other is not None:
            raise ValidationError(f"{other.app_id} is already in Herald (capitals don't matter).")
        return app_id

    def clean_notes(self):
        return one_newline(self.cleaned_data["notes"])

    def clean_support_emails(self):
        return _email_list(self.cleaned_data["support_emails"])

    def clean_owner_emails(self):
        return _email_list(self.cleaned_data["owner_emails"])

    def clean_extra_emails(self):
        return _email_list(self.cleaned_data["extra_emails"])

    def clean(self):
        data = super().clean()
        # A name is kept on its role's contacts, so a name without an email would be lost.
        for name, emails, role in (
            ("support_name", "support_emails", "Support team"),
            ("owner_name", "owner_emails", "Application owner"),
        ):
            if data.get(name, "").strip() and emails in data and not data[emails]:
                self.add_error(
                    emails, f"Enter the {role} email too, or leave {self.fields[name].label} empty."
                )
        return data

    def contact_data(self):
        return {name: self.cleaned_data[name] for name in self.CONTACT_FIELDS}

    def validate_unique(self):
        # Uniqueness (ignoring capitals) is checked by clean_app_id and the service, with a clearer message.
        pass


def contact_initial(application):
    """The contact fields of ApplicationForm, filled from the application's contacts."""
    contacts = list(application.contacts.all())

    def of(role):
        return [c for c in contacts if c.role == role]

    def first_name(items):
        return next((c.name for c in items if c.name), "")

    support, owners = of(ContactRole.SUPPORT), of(ContactRole.OWNER)
    return {
        "support_name": first_name(support),
        "support_emails": ", ".join(c.email for c in support),
        "owner_name": first_name(owners),
        "owner_emails": ", ".join(c.email for c in owners),
        "extra_emails": ", ".join(c.email for c in of(ContactRole.OTHER)),
    }


def changed_contact_fields(application, data):
    """The contact fields whose value in contact_data() from ApplicationForm differs from the application's
    contacts. Emails are compared as set_contacts treats them, as a set: the same addresses in another order aren't
    a change."""
    before = contact_initial(application)
    changed = []
    for k in ApplicationForm.CONTACT_FIELDS:
        new = data[k]
        if isinstance(new, list):
            differs = set(new) != {e for e in before[k].split(", ") if e}
        else:
            differs = before[k].strip() != new.strip()
        if differs:
            changed.append(k)
    return changed


def contacts_changed(application, data):
    """Whether contact_data() differs from the application's contacts. Saving other details alone mustn't take the
    contacts over from Salus, so untouched contacts are left (with their source) as they are."""
    return bool(changed_contact_fields(application, data))


class CloudAccountForm(StyledFormMixin, forms.Form):
    provider = forms.ChoiceField(choices=Provider.choices)
    account_id = forms.CharField(label="Account or subscription ID", max_length=100)
    name = forms.CharField(max_length=200, required=False)
    environment = forms.CharField(max_length=50, required=False)
    notes = forms.CharField(widget=forms.Textarea(attrs={"rows": 2}), required=False)


class AssignForm(StyledFormMixin, forms.Form):
    app_id = forms.CharField(
        label="App ID",
        max_length=64,
        required=False,
        help_text="Leave empty to remove the App ID.",
        widget=forms.TextInput(attrs={"list": "app-id-options", "autocomplete": "off"}),
    )
