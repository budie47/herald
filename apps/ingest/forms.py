from django import forms

from apps.core.forms import StyledFormMixin

from .models import ImportKind


class UploadForm(StyledFormMixin, forms.Form):
    kind = forms.ChoiceField(label="What is it?", choices=ImportKind.choices)
    file = forms.FileField(help_text="CSV, .xlsx or .xlsm. For Excel, the first worksheet is read.")
