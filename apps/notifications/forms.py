from django import forms
from django.utils import timezone

from apps.core.forms import StyledFormMixin

from .models import Source
from .selectors import SCOPES

SEVERITY_FLOOR = [
    ("0", "Any severity"),
    ("5", "Critical"),
    ("4", "High or Critical"),
    ("3", "Medium or higher"),
]


class ChooseForm(StyledFormMixin, forms.Form):
    source = forms.ChoiceField(choices=Source.choices, initial=Source.CLOUD)
    scope = forms.ChoiceField(label="Applications", choices=SCOPES, initial="new")
    min_severity = forms.ChoiceField(
        label="With open findings of", choices=SEVERITY_FLOOR, initial="0", required=False
    )


class RemarkMixin(forms.Form):
    remark = forms.CharField(
        label="Message for the team (optional)",
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="Shown at the top of the email.",
    )


class SendForm(StyledFormMixin, RemarkMixin):
    """The App IDs come as a list of ticked checkboxes (`app_ids`), read by the view."""

    source = forms.ChoiceField(choices=Source.choices, widget=forms.HiddenInput)
    description = forms.CharField(required=False, max_length=255, widget=forms.HiddenInput)


class NotifyForm(StyledFormMixin, RemarkMixin):
    source = forms.ChoiceField(choices=Source.choices, widget=forms.HiddenInput)


class EscalateForm(StyledFormMixin, forms.Form):
    remark = forms.CharField(
        label="Why escalate (included in the email)",
        required=False,
        max_length=2000,
        widget=forms.Textarea(attrs={"rows": 3}),
        help_text="Required when the team has responded.",
    )


class ResponseForm(StyledFormMixin, forms.Form):
    responder = forms.CharField(label="Who responded", max_length=200, required=False)
    responded_on = forms.DateField(
        label="On",
        initial=timezone.localdate,
        widget=forms.DateInput(format="%Y-%m-%d", attrs={"type": "date"}),
    )
    text = forms.CharField(label="What they said", max_length=5000, widget=forms.Textarea(attrs={"rows": 3}))
    close = forms.BooleanField(label="This settles it: close the follow-up", required=False)


class RemarkForm(StyledFormMixin, forms.Form):
    text = forms.CharField(
        label="Remark (not emailed)", max_length=5000, widget=forms.Textarea(attrs={"rows": 2})
    )


class CloseForm(StyledFormMixin, forms.Form):
    text = forms.CharField(label="Why close it (optional)", max_length=2000, required=False)
