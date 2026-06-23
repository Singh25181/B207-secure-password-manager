from django.db import models
from django.contrib.auth.models import User


class Credential(models.Model):
    """
    Stores an encrypted credential entry for a user.

    The `encrypted_password` field contains the Fernet-encrypted password.
    The `website`, `username`, and `notes` fields are stored as plaintext
    metadata to allow searching and display without decryption.

    Django's ORM uses parameterized queries, which prevents SQL injection
    attacks on all database operations.
    """

    user = models.ForeignKey(
        User,
        on_delete=models.CASCADE,
        related_name='credentials',
        help_text='The owner of this credential.'
    )
    website = models.CharField(
        max_length=255,
        help_text='The website or service name (e.g., "github.com").'
    )
    username = models.CharField(
        max_length=255,
        help_text='The login username or email for this service.'
    )
    encrypted_password = models.TextField(
        help_text='The Fernet-encrypted password (never stored in plaintext).'
    )
    notes = models.TextField(
        blank=True,
        default='',
        help_text='Optional notes about this credential.'
    )
    created_at = models.DateTimeField(
        auto_now_add=True,
        help_text='When this credential was first created.'
    )
    updated_at = models.DateTimeField(
        auto_now=True,
        help_text='When this credential was last modified.'
    )

    class Meta:
        ordering = ['-updated_at']
        # Prevent duplicate entries for the same website+username per user
        unique_together = ['user', 'website', 'username']

    def __str__(self):
        return f"{self.website} ({self.username})"
