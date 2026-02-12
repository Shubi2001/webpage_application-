"""
Application configuration.

IMPORTANT: All sensitive values should be loaded from environment variables.
Never commit .env with actual secrets to version control.
"""

import os
from dotenv import load_dotenv

load_dotenv()


class Config:
    """Base configuration class."""

    # Secret key for session signing - MUST be set via environment variable
    # Used for: CSRF tokens, session cookies, Flask-WTF
    SECRET_KEY = os.environ.get("SECRET_KEY") or "dev-secret-change-in-production"

    # Database configuration
    # SQLite for development; use DATABASE_URL for PostgreSQL in production
    SQLALCHEMY_DATABASE_URI = os.environ.get("DATABASE_URL") or "sqlite:///password_manager.db"
    SQLALCHEMY_TRACK_MODIFICATIONS = False

    # Session security
    SESSION_COOKIE_SECURE = os.environ.get("FLASK_ENV") == "production"
    SESSION_COOKIE_HTTPONLY = True  # Prevents JavaScript access to session cookie
    SESSION_COOKIE_SAMESITE = "Lax"  # CSRF protection for cookies

    # Password hashing configuration (bcrypt)
    BCRYPT_LOG_ROUNDS = 12  # Higher = more secure but slower

    # Key derivation for encryption (PBKDF2)
    # Used to derive encryption key from user's master password
    PBKDF2_ITERATIONS = 600000  # NIST recommendation for PBKDF2-HMAC-SHA256
    PBKDF2_SALT_LENGTH = 32
    PBKDF2_KEY_LENGTH = 32  # 256 bits for AES-256

    # OAuth - Social Login (set in .env)
    GOOGLE_OAUTH_CLIENT_ID = os.environ.get("GOOGLE_OAUTH_CLIENT_ID")
    GOOGLE_OAUTH_CLIENT_SECRET = os.environ.get("GOOGLE_OAUTH_CLIENT_SECRET")
    GITHUB_OAUTH_CLIENT_ID = os.environ.get("GITHUB_OAUTH_CLIENT_ID")
    GITHUB_OAUTH_CLIENT_SECRET = os.environ.get("GITHUB_OAUTH_CLIENT_SECRET")
    FACEBOOK_OAUTH_CLIENT_ID = os.environ.get("FACEBOOK_OAUTH_CLIENT_ID")
    FACEBOOK_OAUTH_CLIENT_SECRET = os.environ.get("FACEBOOK_OAUTH_CLIENT_SECRET")
