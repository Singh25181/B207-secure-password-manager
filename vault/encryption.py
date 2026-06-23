"""
Encryption utilities for the Secure Password Manager.

Uses the `cryptography` library (Fernet symmetric encryption) to encrypt
and decrypt stored passwords. Each user gets a unique encryption key
derived from a master key combined with their user ID using PBKDF2.
"""
import base64
import os

from cryptography.fernet import Fernet, InvalidToken
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

# Master encryption key — in production, store this in an environment variable
# or a secrets manager, NOT in source code.
MASTER_KEY = os.environ.get(
    'VAULT_MASTER_KEY',
    'default-master-key-CHANGE-IN-PRODUCTION-abc123!@#'
)


def derive_user_key(user_id):
    """
    Derive a unique Fernet encryption key for a specific user.

    Uses PBKDF2-HMAC-SHA256 key derivation with the user's ID as salt,
    ensuring each user's passwords are encrypted with a different key.

    Args:
        user_id: The integer user ID to derive the key for.

    Returns:
        A Fernet instance initialized with the derived key.
    """
    salt = f"user-salt-{user_id}".encode()
    kdf = PBKDF2HMAC(
        algorithm=hashes.SHA256(),
        length=32,
        salt=salt,
        iterations=480000,  # OWASP recommended minimum
    )
    key = base64.urlsafe_b64encode(kdf.derive(MASTER_KEY.encode()))
    return Fernet(key)


def encrypt_password(plain_text, user_id):
    """
    Encrypt a plaintext password string for a specific user.

    Args:
        plain_text: The password string to encrypt.
        user_id: The owner's user ID (used for key derivation).

    Returns:
        The encrypted password as a string.
    """
    fernet = derive_user_key(user_id)
    encrypted = fernet.encrypt(plain_text.encode())
    return encrypted.decode()


def decrypt_password(encrypted_text, user_id):
    """
    Decrypt an encrypted password string for a specific user.

    Args:
        encrypted_text: The encrypted password string.
        user_id: The owner's user ID (used for key derivation).

    Returns:
        The decrypted plaintext password string.

    Raises:
        InvalidToken: If the encrypted data is corrupted or the wrong key is used.
    """
    fernet = derive_user_key(user_id)
    decrypted = fernet.decrypt(encrypted_text.encode())
    return decrypted.decode()


def generate_password(length=16, use_uppercase=True, use_lowercase=True,
                      use_digits=True, use_special=True):
    """
    Generate a cryptographically secure random password.

    Uses os.urandom() via the secrets module for cryptographic randomness.

    Args:
        length: Desired password length (default 16, min 4, max 128).
        use_uppercase: Include uppercase letters (A-Z).
        use_lowercase: Include lowercase letters (a-z).
        use_digits: Include digits (0-9).
        use_special: Include special characters (!@#$%^&*).

    Returns:
        A randomly generated password string.

    Raises:
        ValueError: If no character sets are selected or length is out of range.
    """
    import secrets
    import string

    if length < 4:
        length = 4
    if length > 128:
        length = 128

    charset = ''
    required_chars = []

    if use_uppercase:
        charset += string.ascii_uppercase
        required_chars.append(secrets.choice(string.ascii_uppercase))
    if use_lowercase:
        charset += string.ascii_lowercase
        required_chars.append(secrets.choice(string.ascii_lowercase))
    if use_digits:
        charset += string.digits
        required_chars.append(secrets.choice(string.digits))
    if use_special:
        special = '!@#$%^&*()_+-=[]{}|;:,.<>?'
        charset += special
        required_chars.append(secrets.choice(special))

    if not charset:
        raise ValueError("At least one character set must be selected.")

    # Fill remaining length with random choices from the full charset
    remaining_length = length - len(required_chars)
    password_chars = required_chars + [
        secrets.choice(charset) for _ in range(remaining_length)
    ]

    # Shuffle to avoid predictable positions of required characters
    # Use Fisher-Yates shuffle with secure random
    for i in range(len(password_chars) - 1, 0, -1):
        j = secrets.randbelow(i + 1)
        password_chars[i], password_chars[j] = password_chars[j], password_chars[i]

    return ''.join(password_chars)
