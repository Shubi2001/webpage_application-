"""
Credential management routes: add, view, edit, delete.

Security:
- All routes require authentication
- Credentials decrypted only after user provides master password (in session)
- CSRF protection on all forms
- SQL injection prevented via SQLAlchemy ORM (parameterized queries)
"""

from flask import Blueprint, render_template, redirect, url_for, flash, request, abort
from flask_login import login_required, current_user

from app import db
from app.models import Credential
from app.forms import CredentialForm
from app.crypto import encrypt_credential, decrypt_credential

credentials_bp = Blueprint("credentials", __name__)


def get_master_password():
    """
    Retrieve master password from session.
    Stored temporarily during login for the session - consider using a more
    secure approach like re-prompting for sensitive operations in production.
    """
    from flask import session
    return session.get("master_password")


def store_master_password_in_session(password: str):
    """Store master password in session for decryption during this session."""
    from flask import session
    session["master_password"] = password


@credentials_bp.route("/")
@login_required
def dashboard():
    """Dashboard showing list of saved credentials."""
    credentials = Credential.query.filter_by(user_id=current_user.id).order_by(Credential.site_name).all()
    master_password = get_master_password()

    decrypted_credentials = []
    if master_password:
        for cred in credentials:
            try:
                decrypted_username = decrypt_credential(cred.encrypted_username, master_password)
                decrypted_password = decrypt_credential(cred.encrypted_password, master_password)
                decrypted_credentials.append({
                    "id": cred.id,
                    "site_name": cred.site_name,
                    "username": decrypted_username,
                    "password": decrypted_password,
                })
            except ValueError:
                # Wrong master password or corrupted data
                decrypted_credentials.append({
                    "id": cred.id,
                    "site_name": cred.site_name,
                    "username": "[Decryption failed]",
                    "password": "[Decryption failed]",
                })
    else:
        # Show placeholder - user needs to enter master password
        decrypted_credentials = [{"id": c.id, "site_name": c.site_name, "username": "***", "password": "***"} for c in credentials]

    return render_template(
        "dashboard.html",
        credentials=decrypted_credentials,
        master_password_set=bool(master_password),
    )


@credentials_bp.route("/unlock", methods=["POST"])
@login_required
def unlock():
    """Store master password in session for decryption (re-verify on each session)."""
    from flask import session
    password = request.form.get("master_password")
    if not password:
        flash("Please enter your master password.", "warning")
        return redirect(url_for("credentials.dashboard"))

    # Verify password is correct
    from app.crypto import verify_password
    if not verify_password(password, current_user.password_hash):
        flash("Invalid master password.", "danger")
        return redirect(url_for("credentials.dashboard"))

    store_master_password_in_session(password)
    flash("Vault unlocked.", "success")
    return redirect(url_for("credentials.dashboard"))


@credentials_bp.route("/lock", methods=["POST"])
@login_required
def lock():
    """Remove master password from session."""
    from flask import session
    session.pop("master_password", None)
    flash("Vault locked.", "info")
    return redirect(url_for("credentials.dashboard"))


@credentials_bp.route("/add", methods=["GET", "POST"])
@login_required
def add():
    """Add a new credential. Encrypts before storage."""
    master_password = get_master_password()
    if not master_password:
        flash("Please unlock your vault first.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = CredentialForm()
    if form.validate_on_submit():
        encrypted_username, _ = encrypt_credential(form.username.data, master_password)
        encrypted_password, _ = encrypt_credential(form.password.data, master_password)

        credential = Credential(
            user_id=current_user.id,
            site_name=form.site_name.data.strip(),
            encrypted_username=encrypted_username,
            encrypted_password=encrypted_password,
        )
        db.session.add(credential)
        db.session.commit()

        flash("Credential added successfully.", "success")
        return redirect(url_for("credentials.dashboard"))

    return render_template("credential_form.html", form=form, credential=None)


@credentials_bp.route("/edit/<int:id>", methods=["GET", "POST"])
@login_required
def edit(id):
    """Edit an existing credential."""
    credential = Credential.query.filter_by(id=id, user_id=current_user.id).first_or_404()

    master_password = get_master_password()
    if not master_password:
        flash("Please unlock your vault first.", "warning")
        return redirect(url_for("credentials.dashboard"))

    form = CredentialForm()
    if form.validate_on_submit():
        encrypted_username, _ = encrypt_credential(form.username.data, master_password)
        encrypted_password, _ = encrypt_credential(form.password.data, master_password)

        credential.site_name = form.site_name.data.strip()
        credential.encrypted_username = encrypted_username
        credential.encrypted_password = encrypted_password
        db.session.commit()

        flash("Credential updated successfully.", "success")
        return redirect(url_for("credentials.dashboard"))

    if request.method == "GET":
        try:
            form.site_name.data = credential.site_name
            form.username.data = decrypt_credential(credential.encrypted_username, master_password)
            form.password.data = decrypt_credential(credential.encrypted_password, master_password)
        except ValueError:
            flash("Could not decrypt credential.", "danger")
            return redirect(url_for("credentials.dashboard"))

    return render_template("credential_form.html", form=form, credential=credential)


@credentials_bp.route("/delete/<int:id>", methods=["POST"])
@login_required
def delete(id):
    """Delete a credential."""
    credential = Credential.query.filter_by(id=id, user_id=current_user.id).first_or_404()
    db.session.delete(credential)
    db.session.commit()
    flash("Credential deleted.", "success")
    return redirect(url_for("credentials.dashboard"))
