"""
Django forms for the Secure Password Manager.

All forms use Django's built-in form framework which provides:
- Automatic CSRF token handling (when used with {% csrf_token %} in templates)
- Input validation and sanitization
- Protection against SQL injection via parameterized queries
- HTML escaping in template rendering (XSS protection)
"""
from django import forms
from django.contrib.auth.forms import UserCreationForm
from django.contrib.auth.models import User


class RegistrationForm(UserCreationForm):
    """
    Extended user registration form with email field.

    Inherits Django's UserCreationForm which handles:
    - Password hashing with PBKDF2-SHA256 + random salt
    - Password strength validation
    - Confirmation password matching
    """
    email = forms.EmailField(
        required=True,
        widget=forms.EmailInput(attrs={
            'class': 'form-input',
            'placeholder': 'Enter your email',
            'autocomplete': 'email',
            'id': 'id_email',
        })
    )

    class Meta:
        model = User
        fields = ['username', 'email', 'password1', 'password2']

    def __init__(self, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.fields['username'].widget.attrs.update({
            'class': 'form-input',
            'placeholder': 'Choose a username',
            'autocomplete': 'username',
            'id': 'id_username',
        })
        self.fields['password1'].widget.attrs.update({
            'class': 'form-input',
            'placeholder': 'Create a password',
            'autocomplete': 'new-password',
            'id': 'id_password1',
        })
        self.fields['password2'].widget.attrs.update({
            'class': 'form-input',
            'placeholder': 'Confirm your password',
            'autocomplete': 'new-password',
            'id': 'id_password2',
        })

    def save(self, commit=True):
        """Save user with email field."""
        user = super().save(commit=False)
        user.email = self.cleaned_data['email']
        if commit:
            user.save()
        return user


class CredentialForm(forms.Form):
    """
    Form for adding or editing a stored credential.

    The password field accepts plaintext input which is encrypted
    before storage in the database.
    """
    website = forms.CharField(
        max_length=255,
        widget=forms.TextInput(attrs={
            'class': 'form-input',
            'placeholder': 'e.g., github.com',
            'id': 'id_website',
        })
    )
    username = forms.CharField(
        max_length=255,
        widget=forms.TextInput(attrs={
            'class': 'form-input',
            'placeholder': 'e.g., john@example.com',
            'id': 'id_cred_username',
        })
    )
    password = forms.CharField(
        widget=forms.TextInput(attrs={
            'class': 'form-input',
            'placeholder': 'Enter or generate a password',
            'id': 'id_cred_password',
        })
    )
    notes = forms.CharField(
        required=False,
        widget=forms.Textarea(attrs={
            'class': 'form-input form-textarea',
            'placeholder': 'Optional notes...',
            'rows': 3,
            'id': 'id_notes',
        })
    )


class PasswordGeneratorForm(forms.Form):
    """
    Form for the password generator with customization options.
    """
    length = forms.IntegerField(
        min_value=4,
        max_value=128,
        initial=16,
        widget=forms.NumberInput(attrs={
            'class': 'form-input',
            'id': 'id_gen_length',
        })
    )
    use_uppercase = forms.BooleanField(
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={
            'class': 'form-checkbox',
            'id': 'id_gen_uppercase',
        })
    )
    use_lowercase = forms.BooleanField(
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={
            'class': 'form-checkbox',
            'id': 'id_gen_lowercase',
        })
    )
    use_digits = forms.BooleanField(
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={
            'class': 'form-checkbox',
            'id': 'id_gen_digits',
        })
    )
    use_special = forms.BooleanField(
        required=False,
        initial=True,
        widget=forms.CheckboxInput(attrs={
            'class': 'form-checkbox',
            'id': 'id_gen_special',
        })
    )
