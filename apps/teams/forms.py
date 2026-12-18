from django import forms

from apps.core.forms import StyledFormMixin
from apps.core.text import EMAIL_MAX_LENGTH, one_newline

from .models import ResolverTeam, split_emails
from .selectors import name_taken


def clean_email_list(text):
    """'A@x.com; b@x.com' -> 'a@x.com, b@x.com', rejecting anything that isn't an email address."""
    emails = split_emails(text)
    # Capped like Escalation contact email and every EmailField: Django's own email check allows up to 320.
    field = forms.EmailField(max_length=None)
    for email in emails:
        try:
            field.clean(email)
        except forms.ValidationError as exc:
            raise forms.ValidationError(f"{email} isn't an email address.") from exc
        if len(email) > EMAIL_MAX_LENGTH:
            raise forms.ValidationError(
                f"{email[:40]}… is too long for an email address ({len(email)} characters, "
                f"at most {EMAIL_MAX_LENGTH})."
            )
    return ", ".join(emails)


class TeamForm(StyledFormMixin, forms.ModelForm):
    """Add or edit a resolver team, in two parts: Team details, and Notification contacts."""

    class Meta:
        model = ResolverTeam
        fields = ["name", "description", "emails", "escalation_name", "escalation_email", "extra_emails"]
        widgets = {
            "description": forms.Textarea(attrs={"rows": 3}),
            "emails": forms.TextInput(attrs={"placeholder": "team@example.com"}),
            "extra_emails": forms.Textarea(attrs={"rows": 2}),
        }

    def clean_name(self):
        name = self.cleaned_data["name"].strip()
        other = name_taken(name, exclude=self.instance)
        if other is not None:
            raise forms.ValidationError(
                f"There is already a team called {other.name} (capitals don't matter)."
            )
        return name

    def clean_description(self):
        return one_newline(self.cleaned_data["description"])

    def clean_emails(self):
        return clean_email_list(self.cleaned_data["emails"])

    def clean_escalation_name(self):
        return self.cleaned_data["escalation_name"].strip()

    def clean_escalation_email(self):
        return self.cleaned_data["escalation_email"].strip().lower()

    def clean_extra_emails(self):
        return clean_email_list(self.cleaned_data["extra_emails"])

    def validate_unique(self):
        # The name (ignoring capitals) is checked by clean_name and the service, with a clearer message.
        pass


class NotifyTeamForm(forms.Form):
    remark = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 2, "class": "form-control"}),
        label="Message (optional)",
        help_text="Added to the email.",
    )
