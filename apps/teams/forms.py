from django import forms

from apps.core.forms import StyledFormMixin

from .models import ResolverTeam, split_emails


class TeamForm(StyledFormMixin, forms.ModelForm):
    class Meta:
        model = ResolverTeam
        fields = ["name", "emails", "escalation_name", "escalation_email", "extra_emails", "description"]
        widgets = {
            "emails": forms.Textarea(attrs={"rows": 2}),
            "extra_emails": forms.Textarea(attrs={"rows": 2}),
            "description": forms.Textarea(attrs={"rows": 3}),
        }

    def _clean_list(self, name):
        emails = split_emails(self.cleaned_data[name])
        field = forms.EmailField()
        for email in emails:
            try:
                field.clean(email)
            except forms.ValidationError as exc:
                raise forms.ValidationError(f"{email} isn't an email address.") from exc
        return ", ".join(emails)

    def clean_emails(self):
        return self._clean_list("emails")

    def clean_extra_emails(self):
        return self._clean_list("extra_emails")


class NotifyTeamForm(forms.Form):
    remark = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={"rows": 2, "class": "form-control"}),
        label="Message (optional)",
        help_text="Added to the email.",
    )
