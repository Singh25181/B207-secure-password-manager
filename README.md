# SecureVault — Secure Password Manager

SecureVault is a secure, premium Django-based password manager designed to store, manage, and generate passwords. All sensitive credentials are encrypted locally on the backend before they are written to the database, ensuring zero-knowledge security at rest.

The project features a responsive, dark glassmorphism interface and is hardened against standard web vulnerabilities (SQL Injection, XSS, CSRF, and Clickjacking).

---

## Core Features

- **User Authentication**: Secure signup and login powered by Django's PBKDF2-SHA256 hashing with a unique random salt per user.
- **Secure Password Storage**: Passwords are encrypted at rest using Fernet symmetric encryption (AES-128-CBC + HMAC-SHA256) with unique keys derived per-user using PBKDF2-HMAC-SHA256.
- **Interactive Password Generator Page**: 
  - Real-time generation of cryptographically secure passwords (using Python's `secrets` module).
  - Dynamic customization (adjust length from 4 to 128, toggle uppercase, lowercase, numbers, and symbols).
  - Live entropy (strength) calculation.
  - One-click copy to clipboard.
  - Seamless "Save to Vault" integration.
- **Dashboard CRUD Operations**: 
  - Unified view of all stored credentials.
  - Live filter/search by website or username.
  - Monogram-based design (displays website initials as clean, dynamic logo cards).
  - Secure AJAX-based password decryption (reveal/hide password toggle).
  - Modify and delete options with CSRF validation.

---

## Security Architecture

1. **Passwords at Rest**: Encrypted with Fernet (AES-128-CBC + HMAC-SHA256) using per-user derived keys.
2. **Master Key Derivation**: PBKDF2-HMAC-SHA256 with 480,000 iterations (OWASP recommended minimum) combining a system master key with the user's ID to generate a user-specific key.
3. **Session Security**: HTTPOnly session cookies, SameSite=Lax controls, and automatic 30-minute session timeouts.
4. **Hardened Headers**: Configured with `X-Frame-Options: DENY` (clickjacking protection) and `X-Content-Type-Options: nosniff`.
5. **CSRF & XSS Protection**: Strict CSRF token validation on all state-changing endpoints, and automatic HTML/JS character escaping on all template values.

---

## Requirements

- **Python**: 3.9 or higher
- **Django**: 5.2+
- **Cryptography**: 44.0+

---

## Installation & Running the Application

Follow these step-by-step instructions to get the application up and running on your local machine:

### 1. Open Terminal and Navigate to Project
Open your system shell (PowerShell or Command Prompt on Windows, Terminal on macOS/Linux) and navigate to the project root directory:
```bash
cd D:\Software\B207\secure-password-manager
```

### 2. Set Up and Activate Virtual Environment
* **On Windows (PowerShell)**:
  ```powershell
  python -m venv venv
  .\venv\Scripts\Activate.ps1
  ```
* **On Windows (Command Prompt)**:
  ```cmd
  python -m venv venv
  venv\Scripts\activate.bat
  ```
* **On macOS/Linux**:
  ```bash
  python3 -m venv venv
  source venv/bin/activate
  ```

### 3. Install Dependencies
Install the required packages using pip:
```bash
pip install -r requirements.txt
```

### 4. Run Database Migrations
Initialize the SQLite database schema by running migrations:
```bash
python manage.py migrate
```

### 5. Populate Demo Data (Optional)
To pre-populate the database with 7 realistic accounts for testing (under user `devid`):
```bash
python demo.py
```

### 6. Start the Development Server
Launch the local Django server:
```bash
python manage.py runserver
```

Once the server starts, navigate to the application in your web browser:
**[http://127.0.0.1:8000/](http://127.0.0.1:8000/)**

---

## Running Automated Tests

A comprehensive test suite of **79 unit tests** covers encryption routines, password generation, user registration/login, CRUD isolation, security vulnerabilities, and page rendering.

To execute the test suite, ensure your virtual environment is active and run:
```bash
python manage.py test
```

For a detailed test log displaying method names and docstrings:
```bash
python manage.py test -v 2
```

---

## Project Directory Structure

```text
secure-password-manager/
├── manage.py                          # Django entry point
├── requirements.txt                   # Project dependencies
├── db.sqlite3                         # SQLite database
├── demo.py                            # Populates database with 7 demo accounts
├── password_manager/                  # Django project configuration
│   ├── settings.py                    # Security-hardened settings
│   ├── urls.py                        # Root URL routing
│   └── wsgi.py                        # Server gateway interface
├── vault/                             # Main vault application logic
│   ├── models.py                      # Credential database model
│   ├── views.py                       # Request views and AJAX handlers
│   ├── urls.py                        # App URL routing
│   ├── forms.py                       # Registration and credential forms
│   ├── encryption.py                  # Cryptographic helpers
│   ├── tests.py                       # 79 unit tests
│   └── migrations/                    # Schema migrations history
├── templates/vault/                   # HTML Templates (sleek, emoji-free styling)
│   ├── base.html                      # Layout shell with navbar and footer
│   ├── home.html                      # Landing splash page
│   ├── login.html                     # Login page
│   ├── register.html                  # Signup page
│   ├── dashboard.html                 # Main dashboard layout
│   ├── add_credential.html            # Add credential view
│   ├── edit_credential.html           # Modify credential view
│   └── generator.html                 # Dedicated password generator page
└── static/css/
    └── style.css                      # Premium dark theme stylesheet
```
