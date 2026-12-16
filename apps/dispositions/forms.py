from django import forms

from apps.core.forms import StyledFormMixin

from .models import Kind, Reason


class DispositionForm(StyledFormMixin, forms.Form):
    kind = forms.ChoiceField(choices=Kind.choices, widget=forms.RadioSelect, label="What is it?")
    scope = forms.ChoiceField(widget=forms.RadioSelect, label="Applies to")
    reason = forms.ChoiceField(
        choices=[("", "Choose…"), *Reason.choices], required=False, label="Why it's wrong"
    )
    explanation = forms.CharField(widget=forms.Textarea(attrs={"rows": 4}), label="Explanation")
    evidence_link = forms.URLField(
        required=False,
        max_length=1000,
        assume_scheme="https",
        label="Link to evidence",
        help_text="A ticket, vendor advisory or document. Or attach files below.",
    )
    ritm = forms.CharField(
        required=False,
        max_length=100,
        label="Exception RITM",
        help_text="Required for a risk acceptance: the approved exception request.",
    )
    review_by = forms.DateField(widget=forms.DateInput(attrs={"type": "date"}), label="Review by")

    def __init__(self, *args, scope_options=(), **kwargs):
        super().__init__(*args, **kwargs)
        self.fields["scope"].choices = [(o["value"], o["label"]) for o in scope_options if o["allowed"]]
        self.fields["scope"].initial = "findings"
        for name in ("kind", "scope"):
            self.fields[name].widget.attrs.pop("class", None)

    def clean(self):
        data = super().clean()
        if data.get("kind") == Kind.FALSE_POSITIVE and not data.get("reason"):
            self.add_error("reason", "Choose why the scanner is wrong.")
        return data


class DecisionForm(forms.Form):
    comment = forms.CharField(
        required=False, widget=forms.Textarea(attrs={"rows": 2, "class": "form-control"})
    )
    review_by = forms.DateField(
        required=False, widget=forms.DateInput(attrs={"type": "date", "class": "form-control"})
    )
