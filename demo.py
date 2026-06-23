import os
import sys
import django

# Add project root to path
sys.path.append(r'd:\Software\B207\secure-password-manager')
os.environ.setdefault('DJANGO_SETTINGS_MODULE', 'password_manager.settings')
django.setup()

from django.contrib.auth.models import User
from vault.models import Credential
from vault.encryption import encrypt_password

try:
    user = User.objects.get(username='devid')
except User.DoesNotExist:
    # If devid doesn't exist, use first or create
    user = User.objects.first()
    if not user:
        user = User.objects.create_user('devid', 'devid@example.com', 'DevidPass123!')

print(f"Adding demo credentials for user: {user.username} (ID: {user.id})")

demo_data = [
    {
        'website': 'github.com',
        'username': 'devid_coder',
        'password': 'ghp_K48Jd9sM2N8a1kLq9z3vX7yB5wQ0rT1sU',
        'notes': 'Developer GitHub account. SSH key also configured on machine.'
    },
    {
        'website': 'google.com',
        'username': 'devid.work@gmail.com',
        'password': 'G-pw-8F9s2K4j1H5d8s2D9s',
        'notes': 'Work Gmail & Google Workspace account.'
    },
    {
        'website': 'aws.amazon.com',
        'username': 'aws-admin-devid',
        'password': 'AWS-SecretAccessKey-9Fk2Ls7Wq1Xm8Zp5',
        'notes': 'Production AWS environment access. Multi-factor authentication (MFA) enabled.'
    },
    {
        'website': 'slack.com',
        'username': 'devid@company.slack.com',
        'password': 'xoxp-1928374650-9283-slack-pass',
        'notes': 'Company slack workspace.'
    },
    {
        'website': 'netflix.com',
        'username': 'devid_movies',
        'password': 'Nf_Premium_7281s9d8!',
        'notes': 'Family sharing account.'
    },
    {
        'website': 'spotify.com',
        'username': 'devid.music',
        'password': 'Sp0t1fy_Melody_9921#',
        'notes': 'Premium Family Plan account.'
    },
    {
        'website': 'banking.chase.com',
        'username': 'chase_devid88',
        'password': 'Chas3_S3cur3_Bank_9!k2',
        'notes': 'Personal checking and savings portal.'
    }
]

for data in demo_data:
    enc_password = encrypt_password(data['password'], user.id)
    # Get or create to prevent integrity errors if duplicate
    cred, created = Credential.objects.get_or_create(
        user=user,
        website=data['website'],
        username=data['username'],
        defaults={
            'encrypted_password': enc_password,
            'notes': data['notes']
        }
    )
    if not created:
        cred.encrypted_password = enc_password
        cred.notes = data['notes']
        cred.save()
    print(f"Saved: {data['website']} ({data['username']})")

print("Demo data setup successfully!")
