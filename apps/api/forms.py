from django import forms

from apps.core.forms import StyledFormMixin

VALIDITY_CHOICES = [
    ("30", "30 days"),
    ("90", "90 days"),
    ("180", "180 days"),
    ("365", "1 year"),
    ("", "Never expires"),
]


class TokenCreateForm(StyledFormMixin, forms.Form):
    name = forms.CharField(max_length=100, help_text="Which system uses it, for example 'EoL service'.")
    valid_for = forms.ChoiceField(choices=VALIDITY_CHOICES, initial="90", required=False, label="Valid for")
