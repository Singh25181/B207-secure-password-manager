"""
Comprehensive Test Suite for Secure Password Manager
=====================================================

This file contains all test cases covering:
- Encryption/Decryption functionality
- Password generation
- User registration and authentication (hashing & salting)
- Credential CRUD operations (Create, Read, Update, Delete)
- Access control and authorization
- Security measures (CSRF, XSS, SQL injection prevention)
- Edge cases and error handling

Run with: python manage.py test vault.tests
"""
import json
import string

from django.test import TestCase, Client, override_settings
from django.urls import reverse
from django.contrib.auth.models import User
from django.contrib.auth.hashers import check_password, is_password_usable

from vault.models import Credential
from vault.encryption import (
    encrypt_password,
    decrypt_password,
    generate_password,
    derive_user_key,
)
from vault.forms import RegistrationForm, CredentialForm, PasswordGeneratorForm


# ===========================================================================
# 1. ENCRYPTION & DECRYPTION TESTS
# ===========================================================================

class EncryptionTests(TestCase):
    """Test the Fernet encryption/decryption utilities."""

    def test_encrypt_and_decrypt_basic(self):
        """Encrypting then decrypting should return the original plaintext."""
        plaintext = "MyS3cur3P@ssw0rd!"
        user_id = 1
        encrypted = encrypt_password(plaintext, user_id)
        decrypted = decrypt_password(encrypted, user_id)
        self.assertEqual(decrypted, plaintext)

    def test_encrypted_text_differs_from_plaintext(self):
        """The encrypted output must not equal the plaintext."""
        plaintext = "test_password_123"
        encrypted = encrypt_password(plaintext, user_id=1)
        self.assertNotEqual(encrypted, plaintext)

    def test_different_users_get_different_ciphertexts(self):
        """Same password encrypted for different users should produce different ciphertexts."""
        plaintext = "shared_password"
        enc_user1 = encrypt_password(plaintext, user_id=1)
        enc_user2 = encrypt_password(plaintext, user_id=2)
        self.assertNotEqual(enc_user1, enc_user2)

    def test_decrypt_with_wrong_user_fails(self):
        """Decrypting with a different user's key should raise an exception."""
        plaintext = "secret_data"
        encrypted = encrypt_password(plaintext, user_id=1)
        with self.assertRaises(Exception):
            decrypt_password(encrypted, user_id=2)

    def test_encrypt_empty_string(self):
        """Encrypting an empty string should work and decrypt back to empty."""
        encrypted = encrypt_password("", user_id=1)
        decrypted = decrypt_password(encrypted, user_id=1)
        self.assertEqual(decrypted, "")

    def test_encrypt_unicode_characters(self):
        """Encryption should handle unicode characters (e.g., emojis, CJK)."""
        plaintext = "пароль_密码_🔐"
        encrypted = encrypt_password(plaintext, user_id=1)
        decrypted = decrypt_password(encrypted, user_id=1)
        self.assertEqual(decrypted, plaintext)

    def test_encrypt_long_password(self):
        """Encryption should handle very long passwords."""
        plaintext = "A" * 10000
        encrypted = encrypt_password(plaintext, user_id=1)
        decrypted = decrypt_password(encrypted, user_id=1)
        self.assertEqual(decrypted, plaintext)

    def test_derive_user_key_deterministic(self):
        """Deriving a key for the same user should always produce the same key."""
        key1 = derive_user_key(42)
        key2 = derive_user_key(42)
        # Fernet objects wrap the same key bytes
        self.assertEqual(key1._signing_key, key2._signing_key)
        self.assertEqual(key1._encryption_key, key2._encryption_key)

    def test_derive_user_key_different_users(self):
        """Different user IDs should produce different keys."""
        key1 = derive_user_key(1)
        key2 = derive_user_key(2)
        self.assertNotEqual(key1._signing_key, key2._signing_key)


# ===========================================================================
# 2. PASSWORD GENERATOR TESTS
# ===========================================================================

class PasswordGeneratorTests(TestCase):
    """Test the cryptographically secure password generator."""

    def test_default_password_length(self):
        """Default generated password should be 16 characters."""
        pw = generate_password()
        self.assertEqual(len(pw), 16)

    def test_custom_length(self):
        """Generated password should match the requested length."""
        for length in [4, 8, 20, 32, 64, 128]:
            pw = generate_password(length=length)
            self.assertEqual(len(pw), length, f"Expected length {length}, got {len(pw)}")

    def test_minimum_length_clamped(self):
        """Length below 4 should be clamped to 4."""
        pw = generate_password(length=1)
        self.assertEqual(len(pw), 4)

    def test_maximum_length_clamped(self):
        """Length above 128 should be clamped to 128."""
        pw = generate_password(length=500)
        self.assertEqual(len(pw), 128)

    def test_contains_uppercase_when_enabled(self):
        """Password should contain uppercase letters when enabled."""
        pw = generate_password(length=50, use_uppercase=True)
        self.assertTrue(any(c in string.ascii_uppercase for c in pw))

    def test_contains_lowercase_when_enabled(self):
        """Password should contain lowercase letters when enabled."""
        pw = generate_password(length=50, use_lowercase=True)
        self.assertTrue(any(c in string.ascii_lowercase for c in pw))

    def test_contains_digits_when_enabled(self):
        """Password should contain digits when enabled."""
        pw = generate_password(length=50, use_digits=True)
        self.assertTrue(any(c in string.digits for c in pw))

    def test_contains_special_when_enabled(self):
        """Password should contain special characters when enabled."""
        pw = generate_password(length=50, use_special=True)
        special = '!@#$%^&*()_+-=[]{}|;:,.<>?'
        self.assertTrue(any(c in special for c in pw))

    def test_only_uppercase(self):
        """With only uppercase enabled, password should contain only uppercase letters."""
        pw = generate_password(length=30, use_uppercase=True, use_lowercase=False,
                               use_digits=False, use_special=False)
        self.assertTrue(all(c in string.ascii_uppercase for c in pw))

    def test_only_digits(self):
        """With only digits enabled, password should contain only digits."""
        pw = generate_password(length=30, use_uppercase=False, use_lowercase=False,
                               use_digits=True, use_special=False)
        self.assertTrue(all(c in string.digits for c in pw))

    def test_no_character_sets_raises_error(self):
        """Selecting no character sets should raise ValueError."""
        with self.assertRaises(ValueError):
            generate_password(use_uppercase=False, use_lowercase=False,
                              use_digits=False, use_special=False)

    def test_passwords_are_random(self):
        """Two generated passwords should (almost certainly) differ."""
        pw1 = generate_password(length=32)
        pw2 = generate_password(length=32)
        self.assertNotEqual(pw1, pw2)


# ===========================================================================
# 3. USER REGISTRATION & AUTHENTICATION TESTS
# ===========================================================================

class UserRegistrationTests(TestCase):
    """Test user registration with password hashing and salting."""

    def setUp(self):
        self.client = Client()
        self.register_url = reverse('register')

    def test_register_page_loads(self):
        """Registration page should return 200 OK."""
        response = self.client.get(self.register_url)
        self.assertEqual(response.status_code, 200)

    def test_successful_registration(self):
        """Valid registration should create a user and redirect to dashboard."""
        response = self.client.post(self.register_url, {
            'username': 'testuser',
            'email': 'test@example.com',
            'password1': 'SecureP@ss123!',
            'password2': 'SecureP@ss123!',
        })
        self.assertEqual(response.status_code, 302)  # Redirect
        self.assertTrue(User.objects.filter(username='testuser').exists())

    def test_password_is_hashed_not_plaintext(self):
        """Stored password should be hashed, not stored as plaintext."""
        self.client.post(self.register_url, {
            'username': 'hashtest',
            'email': 'hash@example.com',
            'password1': 'TestP@ssword99!',
            'password2': 'TestP@ssword99!',
        })
        user = User.objects.get(username='hashtest')
        # Password should NOT be the plaintext
        self.assertNotEqual(user.password, 'TestP@ssword99!')
        # But it should verify correctly with the hasher
        self.assertTrue(check_password('TestP@ssword99!', user.password))
        self.assertTrue(is_password_usable(user.password))

    def test_password_is_salted(self):
        """Each user's password hash should include a unique salt (PBKDF2 format)."""
        self.client.post(self.register_url, {
            'username': 'user_a',
            'email': 'a@example.com',
            'password1': 'SamePassword123!',
            'password2': 'SamePassword123!',
        })
        # Logout user_a so user_b registration can proceed
        self.client.logout()
        self.client.post(self.register_url, {
            'username': 'user_b',
            'email': 'b@example.com',
            'password1': 'SamePassword123!',
            'password2': 'SamePassword123!',
        })
        user_a = User.objects.get(username='user_a')
        user_b = User.objects.get(username='user_b')
        # Even with the same password, hashes should differ (different salts)
        self.assertNotEqual(user_a.password, user_b.password)
        # Both should start with pbkdf2_sha256$ (Django's default hasher)
        self.assertTrue(user_a.password.startswith('pbkdf2_sha256$'))
        self.assertTrue(user_b.password.startswith('pbkdf2_sha256$'))

    def test_registration_password_mismatch(self):
        """Mismatched passwords should not create a user."""
        response = self.client.post(self.register_url, {
            'username': 'mismatch',
            'email': 'mis@example.com',
            'password1': 'Password123!',
            'password2': 'DifferentPassword!',
        })
        self.assertEqual(response.status_code, 200)  # Stays on page
        self.assertFalse(User.objects.filter(username='mismatch').exists())

    def test_registration_weak_password(self):
        """Weak passwords should be rejected by validators."""
        response = self.client.post(self.register_url, {
            'username': 'weakuser',
            'email': 'weak@example.com',
            'password1': '123',
            'password2': '123',
        })
        self.assertEqual(response.status_code, 200)
        self.assertFalse(User.objects.filter(username='weakuser').exists())

    def test_duplicate_username_rejected(self):
        """Duplicate usernames should be rejected."""
        User.objects.create_user('existing', 'ex@example.com', 'Password123!')
        response = self.client.post(self.register_url, {
            'username': 'existing',
            'email': 'new@example.com',
            'password1': 'NewPassword123!',
            'password2': 'NewPassword123!',
        })
        self.assertEqual(response.status_code, 200)
        self.assertEqual(User.objects.filter(username='existing').count(), 1)

    def test_auto_login_after_registration(self):
        """User should be automatically logged in after successful registration."""
        self.client.post(self.register_url, {
            'username': 'autologin',
            'email': 'auto@example.com',
            'password1': 'SecureP@ss123!',
            'password2': 'SecureP@ss123!',
        })
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)  # Should be logged in


class UserLoginTests(TestCase):
    """Test user login/logout authentication flow."""

    def setUp(self):
        self.client = Client()
        self.login_url = reverse('login')
        self.user = User.objects.create_user(
            username='logintest',
            email='login@example.com',
            password='TestP@ss123!'
        )

    def test_login_page_loads(self):
        """Login page should return 200 OK."""
        response = self.client.get(self.login_url)
        self.assertEqual(response.status_code, 200)

    def test_successful_login(self):
        """Valid credentials should log in and redirect to dashboard."""
        response = self.client.post(self.login_url, {
            'username': 'logintest',
            'password': 'TestP@ss123!',
        })
        self.assertEqual(response.status_code, 302)

    def test_login_wrong_password(self):
        """Invalid password should not log in."""
        response = self.client.post(self.login_url, {
            'username': 'logintest',
            'password': 'WrongPassword!',
        })
        self.assertEqual(response.status_code, 200)  # Stays on login page

    def test_login_nonexistent_user(self):
        """Non-existent username should not log in."""
        response = self.client.post(self.login_url, {
            'username': 'nobody',
            'password': 'TestP@ss123!',
        })
        self.assertEqual(response.status_code, 200)

    def test_logout(self):
        """Logout should redirect and prevent access to protected pages."""
        self.client.login(username='logintest', password='TestP@ss123!')
        response = self.client.get(reverse('logout'))
        self.assertEqual(response.status_code, 302)
        # After logout, dashboard should redirect to login
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 302)

    def test_authenticated_user_redirected_from_login(self):
        """Already logged-in users should be redirected from login page."""
        self.client.login(username='logintest', password='TestP@ss123!')
        response = self.client.get(self.login_url)
        self.assertEqual(response.status_code, 302)


# ===========================================================================
# 4. CREDENTIAL CRUD TESTS
# ===========================================================================

class CredentialCRUDTests(TestCase):
    """Test Create, Read, Update, Delete operations for credentials."""

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user(
            username='cruduser',
            email='crud@example.com',
            password='CrudP@ss123!'
        )
        self.client.login(username='cruduser', password='CrudP@ss123!')

    def test_add_credential_page_loads(self):
        """Add credential page should return 200 for authenticated users."""
        response = self.client.get(reverse('add_credential'))
        self.assertEqual(response.status_code, 200)

    def test_create_credential(self):
        """Adding a credential should encrypt the password and save to DB."""
        response = self.client.post(reverse('add_credential'), {
            'website': 'github.com',
            'username': 'myuser',
            'password': 'MyGitHubP@ss!',
            'notes': 'Personal account',
        })
        self.assertEqual(response.status_code, 302)  # Redirect to dashboard
        cred = Credential.objects.get(user=self.user, website='github.com')
        # Password should be stored encrypted, not as plaintext
        self.assertNotEqual(cred.encrypted_password, 'MyGitHubP@ss!')
        # Decrypting should return the original
        decrypted = decrypt_password(cred.encrypted_password, self.user.id)
        self.assertEqual(decrypted, 'MyGitHubP@ss!')

    def test_dashboard_lists_credentials(self):
        """Dashboard should display user's credentials."""
        Credential.objects.create(
            user=self.user,
            website='example.com',
            username='user1',
            encrypted_password=encrypt_password('pass1', self.user.id),
        )
        response = self.client.get(reverse('dashboard'))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'example.com')
        self.assertContains(response, 'user1')

    def test_search_credentials(self):
        """Search should filter credentials by website or username."""
        Credential.objects.create(
            user=self.user,
            website='github.com',
            username='ghuser',
            encrypted_password=encrypt_password('pass', self.user.id),
        )
        Credential.objects.create(
            user=self.user,
            website='gitlab.com',
            username='gluser',
            encrypted_password=encrypt_password('pass', self.user.id),
        )
        response = self.client.get(reverse('dashboard'), {'q': 'github'})
        self.assertContains(response, 'github.com')
        self.assertNotContains(response, 'gitlab.com')

    def test_edit_credential(self):
        """Editing a credential should update it in the database."""
        cred = Credential.objects.create(
            user=self.user,
            website='old-site.com',
            username='olduser',
            encrypted_password=encrypt_password('oldpass', self.user.id),
        )
        response = self.client.post(reverse('edit_credential', args=[cred.id]), {
            'website': 'new-site.com',
            'username': 'newuser',
            'password': 'NewP@ssword!',
            'notes': 'Updated',
        })
        self.assertEqual(response.status_code, 302)
        cred.refresh_from_db()
        self.assertEqual(cred.website, 'new-site.com')
        self.assertEqual(cred.username, 'newuser')
        decrypted = decrypt_password(cred.encrypted_password, self.user.id)
        self.assertEqual(decrypted, 'NewP@ssword!')

    def test_edit_credential_page_loads(self):
        """Edit page should load with pre-filled data."""
        cred = Credential.objects.create(
            user=self.user,
            website='editme.com',
            username='edituser',
            encrypted_password=encrypt_password('editpass', self.user.id),
        )
        response = self.client.get(reverse('edit_credential', args=[cred.id]))
        self.assertEqual(response.status_code, 200)
        self.assertContains(response, 'editme.com')

    def test_delete_credential(self):
        """Deleting a credential should remove it from the database."""
        cred = Credential.objects.create(
            user=self.user,
            website='delete-me.com',
            username='deluser',
            encrypted_password=encrypt_password('delpass', self.user.id),
        )
        response = self.client.post(reverse('delete_credential', args=[cred.id]))
        self.assertEqual(response.status_code, 302)
        self.assertFalse(Credential.objects.filter(id=cred.id).exists())

    def test_view_password_ajax(self):
        """AJAX endpoint should return decrypted password as JSON."""
        cred = Credential.objects.create(
            user=self.user,
            website='ajax-test.com',
            username='ajaxuser',
            encrypted_password=encrypt_password('AjaxP@ss!', self.user.id),
        )
        response = self.client.get(
            reverse('view_password', args=[cred.id]),
            HTTP_X_REQUESTED_WITH='XMLHttpRequest'
        )
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.content)
        self.assertEqual(data['password'], 'AjaxP@ss!')


# ===========================================================================
# 5. ACCESS CONTROL & AUTHORIZATION TESTS
# ===========================================================================

class AccessControlTests(TestCase):
    """Test that users can only access their own credentials."""

    def setUp(self):
        self.client = Client()
        self.user1 = User.objects.create_user('user1', 'u1@e.com', 'P@ssword1!')
        self.user2 = User.objects.create_user('user2', 'u2@e.com', 'P@ssword2!')
        self.cred1 = Credential.objects.create(
            user=self.user1,
            website='user1-site.com',
            username='u1',
            encrypted_password=encrypt_password('u1pass', self.user1.id),
        )

    def test_unauthenticated_redirect(self):
        """Unauthenticated users should be redirected to login."""
        protected_urls = [
            reverse('dashboard'),
            reverse('add_credential'),
            reverse('edit_credential', args=[self.cred1.id]),
        ]
        for url in protected_urls:
            response = self.client.get(url)
            self.assertEqual(response.status_code, 302, f"URL {url} should redirect")
            self.assertIn('/login/', response.url)

    def test_cannot_view_other_users_credential(self):
        """User2 should not be able to view User1's credential."""
        self.client.login(username='user2', password='P@ssword2!')
        response = self.client.get(
            reverse('view_password', args=[self.cred1.id]),
        )
        self.assertEqual(response.status_code, 404)

    def test_cannot_edit_other_users_credential(self):
        """User2 should not be able to edit User1's credential."""
        self.client.login(username='user2', password='P@ssword2!')
        response = self.client.post(reverse('edit_credential', args=[self.cred1.id]), {
            'website': 'hacked.com',
            'username': 'hacker',
            'password': 'hacked!',
            'notes': '',
        })
        self.assertEqual(response.status_code, 404)

    def test_cannot_delete_other_users_credential(self):
        """User2 should not be able to delete User1's credential."""
        self.client.login(username='user2', password='P@ssword2!')
        response = self.client.post(reverse('delete_credential', args=[self.cred1.id]))
        self.assertEqual(response.status_code, 404)
        self.assertTrue(Credential.objects.filter(id=self.cred1.id).exists())

    def test_dashboard_only_shows_own_credentials(self):
        """Dashboard should only show credentials belonging to the logged-in user."""
        Credential.objects.create(
            user=self.user2,
            website='user2-site.com',
            username='u2',
            encrypted_password=encrypt_password('u2pass', self.user2.id),
        )
        self.client.login(username='user1', password='P@ssword1!')
        response = self.client.get(reverse('dashboard'))
        self.assertContains(response, 'user1-site.com')
        self.assertNotContains(response, 'user2-site.com')


# ===========================================================================
# 6. SECURITY TESTS (CSRF, XSS, SQL Injection)
# ===========================================================================

class SecurityTests(TestCase):
    """Test security measures against common web vulnerabilities."""

    def setUp(self):
        self.client = Client(enforce_csrf_checks=True)
        self.user = User.objects.create_user('secuser', 'sec@e.com', 'SecP@ss123!')

    def test_csrf_token_present_in_login_form(self):
        """Login form should contain a CSRF token."""
        response = self.client.get(reverse('login'))
        self.assertContains(response, 'csrfmiddlewaretoken')

    def test_csrf_token_present_in_register_form(self):
        """Register form should contain a CSRF token."""
        response = self.client.get(reverse('register'))
        self.assertContains(response, 'csrfmiddlewaretoken')

    def test_post_without_csrf_token_rejected(self):
        """POST requests without CSRF token should be rejected (403)."""
        response = self.client.post(reverse('login'), {
            'username': 'secuser',
            'password': 'SecP@ss123!',
        })
        self.assertEqual(response.status_code, 403)

    def test_xss_in_website_field_is_escaped(self):
        """HTML/JavaScript in credential fields should be escaped in output."""
        client = Client()  # Without CSRF enforcement for this test
        client.login(username='secuser', password='SecP@ss123!')
        xss_payload = '<script>alert("XSS")</script>'
        Credential.objects.create(
            user=self.user,
            website=xss_payload,
            username='xssuser',
            encrypted_password=encrypt_password('pass', self.user.id),
        )
        response = client.get(reverse('dashboard'))
        content = response.content.decode()
        # Django auto-escapes: < becomes &lt;, > becomes &gt;
        # The escaped version of the payload should be present
        self.assertIn('&lt;script&gt;alert', content)
        # The raw XSS payload should NOT appear in the rendered credential data
        self.assertNotIn('<script>alert("XSS")</script>', content)

    def test_xss_in_username_field_is_escaped(self):
        """HTML in username should be escaped."""
        client = Client()
        client.login(username='secuser', password='SecP@ss123!')
        xss_payload = '<img src=x onerror=alert(1)>'
        Credential.objects.create(
            user=self.user,
            website='safe-site.com',
            username=xss_payload,
            encrypted_password=encrypt_password('pass', self.user.id),
        )
        response = client.get(reverse('dashboard'))
        self.assertNotContains(response, '<img src=x')

    def test_sql_injection_in_search_is_safe(self):
        """SQL injection attempts in the search field should not cause errors."""
        client = Client()
        client.login(username='secuser', password='SecP@ss123!')
        # Classic SQL injection payloads
        payloads = [
            "'; DROP TABLE vault_credential; --",
            "1' OR '1'='1",
            "admin'--",
            "1; DELETE FROM auth_user WHERE 1=1;--",
        ]
        for payload in payloads:
            response = client.get(reverse('dashboard'), {'q': payload})
            self.assertEqual(response.status_code, 200,
                             f"SQL injection payload caused error: {payload}")
        # Database tables should still exist
        self.assertTrue(User.objects.filter(username='secuser').exists())

    def test_sql_injection_in_credential_fields(self):
        """SQL injection in credential form fields should be handled safely."""
        client = Client()
        client.login(username='secuser', password='SecP@ss123!')
        response = client.post(reverse('add_credential'), {
            'website': "'; DROP TABLE vault_credential;--",
            'username': "admin' OR '1'='1",
            'password': 'test123',
            'notes': "Robert'); DROP TABLE vault_credential;--",
        })
        # Should either succeed (storing the payload as text) or show validation error
        self.assertIn(response.status_code, [200, 302])
        # Table should still exist
        self.assertTrue(Credential.objects.model._meta.db_table is not None)

    def test_delete_requires_post_method(self):
        """DELETE should only work via POST, not GET (CSRF via GET prevention)."""
        client = Client()
        client.login(username='secuser', password='SecP@ss123!')
        cred = Credential.objects.create(
            user=self.user,
            website='noget.com',
            username='u',
            encrypted_password=encrypt_password('p', self.user.id),
        )
        response = client.get(reverse('delete_credential', args=[cred.id]))
        self.assertEqual(response.status_code, 405)  # Method Not Allowed
        self.assertTrue(Credential.objects.filter(id=cred.id).exists())

    def test_security_headers_present(self):
        """Response should include security headers."""
        client = Client()
        response = client.get(reverse('home'))
        self.assertEqual(response['X-Frame-Options'], 'DENY')
        self.assertEqual(response['X-Content-Type-Options'], 'nosniff')


# ===========================================================================
# 7. FORM VALIDATION TESTS
# ===========================================================================

class FormValidationTests(TestCase):
    """Test Django form validation."""

    def test_registration_form_valid(self):
        """Valid registration data should pass form validation."""
        form = RegistrationForm(data={
            'username': 'formtest',
            'email': 'form@example.com',
            'password1': 'StrongP@ss123!',
            'password2': 'StrongP@ss123!',
        })
        self.assertTrue(form.is_valid())

    def test_registration_form_invalid_email(self):
        """Invalid email should fail validation."""
        form = RegistrationForm(data={
            'username': 'formtest',
            'email': 'not-an-email',
            'password1': 'StrongP@ss123!',
            'password2': 'StrongP@ss123!',
        })
        self.assertFalse(form.is_valid())
        self.assertIn('email', form.errors)

    def test_credential_form_valid(self):
        """Valid credential data should pass form validation."""
        form = CredentialForm(data={
            'website': 'example.com',
            'username': 'user@example.com',
            'password': 'SomePassword!',
            'notes': 'Optional notes',
        })
        self.assertTrue(form.is_valid())

    def test_credential_form_missing_required(self):
        """Missing required fields should fail validation."""
        form = CredentialForm(data={
            'website': '',
            'username': '',
            'password': '',
        })
        self.assertFalse(form.is_valid())
        self.assertIn('website', form.errors)
        self.assertIn('username', form.errors)
        self.assertIn('password', form.errors)

    def test_credential_form_notes_optional(self):
        """Notes field should be optional."""
        form = CredentialForm(data={
            'website': 'example.com',
            'username': 'user',
            'password': 'pass',
            'notes': '',  # Empty notes should be OK
        })
        self.assertTrue(form.is_valid())

    def test_password_generator_form_valid(self):
        """Valid generator settings should pass validation."""
        form = PasswordGeneratorForm(data={
            'length': 20,
            'use_uppercase': True,
            'use_lowercase': True,
            'use_digits': True,
            'use_special': False,
        })
        self.assertTrue(form.is_valid())

    def test_password_generator_form_invalid_length(self):
        """Length outside min/max should fail validation."""
        form = PasswordGeneratorForm(data={
            'length': 0,
        })
        self.assertFalse(form.is_valid())


# ===========================================================================
# 8. PASSWORD GENERATION API TESTS
# ===========================================================================

class PasswordGenerationAPITests(TestCase):
    """Test the password generation AJAX endpoint."""

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user('apiuser', 'api@e.com', 'ApiP@ss123!')
        self.client.login(username='apiuser', password='ApiP@ss123!')

    def test_generate_password_endpoint(self):
        """API should return a generated password as JSON."""
        response = self.client.get(reverse('generate_password'), {
            'length': '20',
            'uppercase': 'true',
            'lowercase': 'true',
            'digits': 'true',
            'special': 'true',
        })
        self.assertEqual(response.status_code, 200)
        data = json.loads(response.content)
        self.assertIn('password', data)
        self.assertEqual(len(data['password']), 20)

    def test_generate_password_custom_options(self):
        """API should respect custom character options."""
        response = self.client.get(reverse('generate_password'), {
            'length': '10',
            'uppercase': 'false',
            'lowercase': 'false',
            'digits': 'true',
            'special': 'false',
        })
        data = json.loads(response.content)
        self.assertTrue(all(c in string.digits for c in data['password']))

    def test_generate_password_requires_auth(self):
        """Unauthenticated users should be redirected."""
        client = Client()
        response = client.get(reverse('generate_password'))
        self.assertEqual(response.status_code, 302)


# ===========================================================================
# 9. MODEL TESTS
# ===========================================================================

class CredentialModelTests(TestCase):
    """Test the Credential model."""

    def setUp(self):
        self.user = User.objects.create_user('modeluser', 'model@e.com', 'ModelP@ss!')

    def test_credential_creation(self):
        """Credential should be created with all fields."""
        cred = Credential.objects.create(
            user=self.user,
            website='test.com',
            username='testuser',
            encrypted_password='encrypted_data_here',
            notes='Test note',
        )
        self.assertEqual(str(cred), 'test.com (testuser)')
        self.assertIsNotNone(cred.created_at)
        self.assertIsNotNone(cred.updated_at)

    def test_credential_ordering(self):
        """Credentials should be ordered by updated_at descending."""
        from django.utils import timezone
        import datetime

        cred1 = Credential.objects.create(
            user=self.user, website='first.com', username='u1',
            encrypted_password='enc1',
        )
        cred2 = Credential.objects.create(
            user=self.user, website='second.com', username='u2',
            encrypted_password='enc2',
        )
        # Force different timestamps to avoid microsecond ties
        earlier = timezone.now() - datetime.timedelta(minutes=5)
        Credential.objects.filter(pk=cred1.pk).update(updated_at=earlier)
        creds = list(Credential.objects.filter(user=self.user))
        # cred2 (more recent) should come first
        self.assertEqual(creds[0].website, 'second.com')  # Most recent first

    def test_cascade_delete_on_user_removal(self):
        """Deleting a user should delete all their credentials."""
        Credential.objects.create(
            user=self.user, website='cascade.com', username='u',
            encrypted_password='enc',
        )
        user_id = self.user.id
        self.user.delete()
        self.assertFalse(Credential.objects.filter(user_id=user_id).exists())

    def test_unique_together_constraint(self):
        """Same website+username for the same user should raise IntegrityError."""
        Credential.objects.create(
            user=self.user, website='dup.com', username='same',
            encrypted_password='enc1',
        )
        from django.db import IntegrityError
        with self.assertRaises(IntegrityError):
            Credential.objects.create(
                user=self.user, website='dup.com', username='same',
                encrypted_password='enc2',
            )


# ===========================================================================
# 10. EDGE CASE & INTEGRATION TESTS
# ===========================================================================

class EdgeCaseTests(TestCase):
    """Test edge cases and integration scenarios."""

    def setUp(self):
        self.client = Client()
        self.user = User.objects.create_user('edgeuser', 'edge@e.com', 'EdgeP@ss123!')
        self.client.login(username='edgeuser', password='EdgeP@ss123!')

    def test_add_credential_with_special_characters(self):
        """Credentials with special characters should be stored correctly."""
        response = self.client.post(reverse('add_credential'), {
            'website': 'https://example.com/login?param=1&other=2',
            'username': 'user+alias@example.com',
            'password': 'P@$$w0rd!#%^&*()',
            'notes': 'Notes with "quotes" and <angles>',
        })
        self.assertEqual(response.status_code, 302)
        cred = Credential.objects.get(user=self.user)
        decrypted = decrypt_password(cred.encrypted_password, self.user.id)
        self.assertEqual(decrypted, 'P@$$w0rd!#%^&*()')

    def test_home_page_redirects_authenticated_user(self):
        """Authenticated users visiting home should be redirected to dashboard."""
        response = self.client.get(reverse('home'))
        self.assertEqual(response.status_code, 302)
        self.assertIn('/dashboard/', response.url)

    def test_nonexistent_credential_returns_404(self):
        """Accessing a non-existent credential should return 404."""
        response = self.client.get(reverse('view_password', args=[99999]))
        self.assertEqual(response.status_code, 404)

    def test_multiple_credentials_same_website_different_usernames(self):
        """User should be able to store multiple accounts for the same website."""
        self.client.post(reverse('add_credential'), {
            'website': 'github.com',
            'username': 'personal@email.com',
            'password': 'PersonalPass!',
            'notes': '',
        })
        self.client.post(reverse('add_credential'), {
            'website': 'github.com',
            'username': 'work@company.com',
            'password': 'WorkPass!',
            'notes': '',
        })
        creds = Credential.objects.filter(user=self.user, website='github.com')
        self.assertEqual(creds.count(), 2)

    def test_empty_search_shows_all(self):
        """Empty search query should show all credentials."""
        Credential.objects.create(
            user=self.user, website='site1.com', username='u1',
            encrypted_password=encrypt_password('p1', self.user.id),
        )
        Credential.objects.create(
            user=self.user, website='site2.com', username='u2',
            encrypted_password=encrypt_password('p2', self.user.id),
        )
        response = self.client.get(reverse('dashboard'), {'q': ''})
        self.assertContains(response, 'site1.com')
        self.assertContains(response, 'site2.com')


# ===========================================================================
# 11. PASSWORD GENERATOR PAGE TESTS
# ===========================================================================

class PasswordGeneratorPageTests(TestCase):
    """Test the dedicated password generator page and its integrations."""

    def setUp(self):
        self.client = Client()
        self.generator_url = reverse('password_generator')
        self.user = User.objects.create_user('genpageuser', 'genpage@e.com', 'GenPageP@ss123!')

    def test_generator_page_loads_anonymous(self):
        """Anonymous users should be able to load the password generator page."""
        response = self.client.get(self.generator_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'vault/generator.html')
        self.assertContains(response, 'Password Generator')
        # Check that it displays login/signup CTA since anonymous
        self.assertContains(response, 'Want to store this password securely?')

    def test_generator_page_loads_authenticated(self):
        """Authenticated users should be able to load the password generator page."""
        self.client.login(username='genpageuser', password='GenPageP@ss123!')
        response = self.client.get(self.generator_url)
        self.assertEqual(response.status_code, 200)
        self.assertTemplateUsed(response, 'vault/generator.html')
        self.assertContains(response, 'Password Generator')
        # Should not display the login/signup CTA
        self.assertNotContains(response, 'Want to store this password securely?')
        # Should display the save to vault button
        self.assertContains(response, 'Save to Vault')

    def test_add_credential_page_prefills_password(self):
        """Visiting add credential page with a password parameter should pre-populate the form."""
        self.client.login(username='genpageuser', password='GenPageP@ss123!')
        url = reverse('add_credential') + '?password=TestPreFilled123_xyz'
        response = self.client.get(url)
        self.assertEqual(response.status_code, 200)
        # Verify the prefilled password exists in the input field value
        self.assertContains(response, 'value="TestPreFilled123_xyz"')
