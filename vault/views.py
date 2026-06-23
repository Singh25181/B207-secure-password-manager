"""
Views for the Secure Password Manager vault app.

All views that modify data require authentication (@login_required)
and use Django's CSRF protection via {% csrf_token %} in templates.
Django's ORM prevents SQL injection, and template auto-escaping prevents XSS.
"""
from django.shortcuts import render, redirect, get_object_or_404
from django.contrib.auth import login, logout, authenticate
from django.contrib.auth.decorators import login_required
from django.contrib import messages
from django.http import JsonResponse
from django.views.decorators.http import require_POST

from django.db import models as db_models

from .models import Credential
from .forms import RegistrationForm, CredentialForm, PasswordGeneratorForm
from .encryption import encrypt_password, decrypt_password, generate_password


# ---------------------------------------------------------------------------
# Public views (no authentication required)
# ---------------------------------------------------------------------------

def home_view(request):
    """Landing page. Redirects authenticated users to the dashboard."""
    if request.user.is_authenticated:
        return redirect('dashboard')
    return render(request, 'vault/home.html')


def register_view(request):
    """
    User registration view.

    Uses Django's UserCreationForm which automatically:
    - Hashes passwords with PBKDF2-SHA256
    - Adds a unique random salt per user
    - Validates password strength
    """
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        form = RegistrationForm(request.POST)
        if form.is_valid():
            user = form.save()
            login(request, user)
            messages.success(request, 'Account created successfully! Welcome to SecureVault.')
            return redirect('dashboard')
        else:
            messages.error(request, 'Please correct the errors below.')
    else:
        form = RegistrationForm()

    return render(request, 'vault/register.html', {'form': form})


def login_view(request):
    """
    User login view with authentication.

    Django's authenticate() function compares the provided password against
    the stored PBKDF2-hashed + salted password hash.
    """
    if request.user.is_authenticated:
        return redirect('dashboard')

    if request.method == 'POST':
        username = request.POST.get('username', '').strip()
        password = request.POST.get('password', '')

        user = authenticate(request, username=username, password=password)
        if user is not None:
            login(request, user)
            messages.success(request, f'Welcome back, {user.username}!')
            # Redirect to 'next' parameter if present, otherwise dashboard
            next_url = request.POST.get('next', request.GET.get('next', 'dashboard'))
            return redirect(next_url)
        else:
            messages.error(request, 'Invalid username or password.')

    return render(request, 'vault/login.html')


@login_required
def logout_view(request):
    """Log out the current user and redirect to login page."""
    logout(request)
    messages.info(request, 'You have been logged out.')
    return redirect('login')


def generator_page_view(request):
    """
    Dedicated password generator page.
    Accessible to both anonymous and authenticated users.
    """
    form = PasswordGeneratorForm()
    return render(request, 'vault/generator.html', {'form': form})


# ---------------------------------------------------------------------------
# Protected views (authentication required)
# ---------------------------------------------------------------------------

@login_required
def dashboard_view(request):
    """
    Main dashboard showing all stored credentials for the logged-in user.

    Uses Django ORM filtering (parameterized queries) to prevent SQL injection.
    Supports search functionality.
    """
    query = request.GET.get('q', '').strip()
    credentials = Credential.objects.filter(user=request.user)

    if query:
        credentials = credentials.filter(
            db_models.Q(website__icontains=query) |
            db_models.Q(username__icontains=query)
        )

    return render(request, 'vault/dashboard.html', {
        'credentials': credentials,
        'query': query,
    })


@login_required
def add_credential_view(request):
    """
    Add a new credential to the vault.

    The password is encrypted using Fernet before being stored in the database.
    """
    if request.method == 'POST':
        form = CredentialForm(request.POST)
        if form.is_valid():
            # Encrypt the password before storing
            encrypted_pw = encrypt_password(
                form.cleaned_data['password'],
                request.user.id
            )

            try:
                Credential.objects.create(
                    user=request.user,
                    website=form.cleaned_data['website'],
                    username=form.cleaned_data['username'],
                    encrypted_password=encrypted_pw,
                    notes=form.cleaned_data['notes'],
                )
                messages.success(request, 'Credential saved successfully!')
                return redirect('dashboard')
            except Exception:
                messages.error(
                    request,
                    'A credential for this website and username already exists.'
                )
    else:
        initial = {}
        if 'password' in request.GET:
            initial['password'] = request.GET.get('password')
        form = CredentialForm(initial=initial)

    gen_form = PasswordGeneratorForm()
    return render(request, 'vault/add_credential.html', {
        'form': form,
        'gen_form': gen_form,
    })


@login_required
def edit_credential_view(request, credential_id):
    """
    Edit an existing credential.

    Only the credential's owner can edit it (filtered by user=request.user).
    """
    credential = get_object_or_404(
        Credential, id=credential_id, user=request.user
    )

    if request.method == 'POST':
        form = CredentialForm(request.POST)
        if form.is_valid():
            credential.website = form.cleaned_data['website']
            credential.username = form.cleaned_data['username']
            credential.encrypted_password = encrypt_password(
                form.cleaned_data['password'],
                request.user.id
            )
            credential.notes = form.cleaned_data['notes']
            credential.save()
            messages.success(request, 'Credential updated successfully!')
            return redirect('dashboard')
    else:
        # Decrypt password for pre-filling the edit form
        decrypted_pw = decrypt_password(
            credential.encrypted_password, request.user.id
        )
        form = CredentialForm(initial={
            'website': credential.website,
            'username': credential.username,
            'password': decrypted_pw,
            'notes': credential.notes,
        })

    gen_form = PasswordGeneratorForm()
    return render(request, 'vault/edit_credential.html', {
        'form': form,
        'gen_form': gen_form,
        'credential': credential,
    })


@login_required
@require_POST
def delete_credential_view(request, credential_id):
    """
    Delete a credential from the vault.

    Only the credential's owner can delete it.
    Requires POST method to prevent CSRF via GET requests.
    """
    credential = get_object_or_404(
        Credential, id=credential_id, user=request.user
    )
    credential.delete()
    messages.success(request, 'Credential deleted successfully!')
    return redirect('dashboard')


@login_required
def view_password_view(request, credential_id):
    """
    Decrypt and return a password via AJAX request.

    Returns JSON response with the decrypted password.
    Only the credential's owner can view it.
    """
    credential = get_object_or_404(
        Credential, id=credential_id, user=request.user
    )
    try:
        decrypted_pw = decrypt_password(
            credential.encrypted_password, request.user.id
        )
        return JsonResponse({'password': decrypted_pw})
    except Exception:
        return JsonResponse({'error': 'Failed to decrypt password.'}, status=500)


@login_required
def generate_password_view(request):
    """
    Generate a random password via AJAX request.

    Returns JSON response with the generated password.
    """
    length = int(request.GET.get('length', 16))
    use_uppercase = request.GET.get('uppercase', 'true') == 'true'
    use_lowercase = request.GET.get('lowercase', 'true') == 'true'
    use_digits = request.GET.get('digits', 'true') == 'true'
    use_special = request.GET.get('special', 'true') == 'true'

    try:
        password = generate_password(
            length=length,
            use_uppercase=use_uppercase,
            use_lowercase=use_lowercase,
            use_digits=use_digits,
            use_special=use_special,
        )
        return JsonResponse({'password': password})
    except ValueError as e:
        return JsonResponse({'error': str(e)}, status=400)
