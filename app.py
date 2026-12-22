from flask import (
    Flask, render_template, request,
    redirect, url_for, session
)
from functools import wraps
from datetime import timedelta
import os
import sqlite3
import re

from database import (
    init_db,
    register_user,
    authenticate_user,
    record_activity
)

from encryption import encrypt_text, decrypt_text
from cryptography.fernet import InvalidToken


BASE_DIR = os.path.dirname(os.path.abspath(__file__))
DATABASE = os.path.join(BASE_DIR, "users.db")

app = Flask(
    __name__,
    template_folder=os.path.join(BASE_DIR, "templates")
)

app.secret_key = os.environ.get(
    "SECRET_KEY",
    "PFT-Local-Development-Secret-Key-Change-Before-Deployment"
)

app.config["SESSION_COOKIE_HTTPONLY"] = True
app.config["SESSION_COOKIE_SAMESITE"] = "Lax"
app.config["SESSION_COOKIE_SECURE"] = False
app.config["PERMANENT_SESSION_LIFETIME"] = timedelta(minutes=30)

init_db()


# Input Validation
def valid_email(email):
    pattern = r"^[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}$"
    return bool(re.fullmatch(pattern, email))


def valid_username(username):
    return (
        3 <= len(username) <= 30
        and bool(re.fullmatch(r"[A-Za-z0-9_ ]+", username))
    )


# Strong Password Validation
def valid_password(password):
    return (
        len(password) >= 8
        and len(password) <= 128
        and bool(re.search(r"[A-Z]", password))
        and bool(re.search(r"[a-z]", password))
        and bool(re.search(r"[0-9]", password))
        and bool(re.search(r"[^A-Za-z0-9]", password))
    )


# Login Protection
def login_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))
        return function(*args, **kwargs)
    return wrapper


# Admin Protection
def admin_required(function):
    @wraps(function)
    def wrapper(*args, **kwargs):
        if not session.get("user_id"):
            return redirect(url_for("login"))

        if session.get("role") != "admin":
            return "Access Denied: Admin only", 403

        return function(*args, **kwargs)
    return wrapper


# Prevent Browser Cache
@app.after_request
def prevent_cache(response):
    response.headers["Cache-Control"] = (
        "no-store, no-cache, must-revalidate, private"
    )
    response.headers["Pragma"] = "no-cache"
    response.headers["Expires"] = "0"
    return response


# Home
@app.route("/")
def home():
    return render_template("index.html")


# Registration
@app.route("/register", methods=["GET", "POST"])
def register():
    message = ""

    if request.method == "POST":
        username = request.form.get("username", "").strip()
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        if not valid_username(username):
            message = (
                "Username must be 3-30 characters and "
                "contain only letters, numbers, spaces or underscores."
            )

        elif not valid_email(email):
            message = "Please enter a valid email address."

        elif len(password) < 8:
            message = "Password must contain at least 8 characters."

        elif len(password) > 128:
            message = "Password must not exceed 128 characters."

        elif not valid_password(password):
            message = (
                "Password must include at least one uppercase letter, "
                "one lowercase letter, one number and one special character."
            )

        else:
            success = register_user(username, email, password)

            if success:
                return redirect(url_for("login", status="success"))

            message = "This email is already registered."

    return render_template("register.html", message=message)


# Login
@app.route("/login", methods=["GET", "POST"])
def login():
    message = ""

    if request.method == "POST":
        email = request.form.get("email", "").strip()
        password = request.form.get("password", "")

        user = authenticate_user(email, password)

        if user:
            session.clear()
            session.permanent = True

            session["user_id"] = user["id"]
            session["username"] = user["username"]
            session["role"] = user["role"]

            record_activity(
                user["id"],
                user["username"],
                "Login"
            )

            return redirect(url_for("home"))

        message = "Invalid email or password."

    if request.args.get("status") == "success":
        message = "Registration successful! Please log in."

    return render_template("login.html", message=message)


# Logout
@app.route("/logout")
def logout():
    if session.get("user_id"):
        record_activity(
            session["user_id"],
            session.get("username", "Unknown"),
            "Logout"
        )

    session.clear()
    return redirect(url_for("home"))


# Admin Dashboard
@app.route("/admin")
@admin_required
def admin_dashboard():
    connection = sqlite3.connect(DATABASE)
    connection.row_factory = sqlite3.Row

    try:
        users = connection.execute(
            """
            SELECT id, username, email, role, created_at
            FROM users
            ORDER BY id DESC
            """
        ).fetchall()

        activities = connection.execute(
            """
            SELECT user_id, username, activity, activity_time
            FROM login_activity
            ORDER BY id DESC
            """
        ).fetchall()

    finally:
        connection.close()

    return render_template(
        "admin.html",
        users=users,
        activities=activities
    )


# Password Checker
@app.route("/password-checker")
@login_required
def password_checker():
    return render_template("password-checker.html")


# Password Generator
@app.route("/password-generator")
@login_required
def password_generator():
    return render_template("password-generator.html")


# Hacking Awareness
@app.route("/hacking-awareness")
@login_required
def hacking_awareness():
    return render_template("hacking-awareness.html")


# Phishing Awareness
@app.route("/phishing-awareness")
@login_required
def phishing_awareness():
    return render_template("phishing-awareness.html")


# Identifying Phishing
@app.route("/identifying-phishing")
@login_required
def identifying_phishing():
    return render_template("identify-phishing.html")


# Security Tips
@app.route("/security-tips")
@login_required
def security_tips():
    return render_template("security-tips.html")


# Safety Quiz
@app.route("/safety-quiz")
@login_required
def safety_quiz():
    return render_template("safety-quiz.html")


# AES Encryption and Decryption
@app.route("/encryption", methods=["GET", "POST"])
@login_required
def encryption():
    message = ""
    result = ""
    action = ""

    if request.method == "POST":
        text = request.form.get("text", "")
        action = request.form.get("action", "")

        if not text.strip():
            message = "Please enter some text."

        elif len(text) > 5000:
            message = "Text must not exceed 5000 characters."

        elif action == "encrypt":
            result = encrypt_text(text)

        elif action == "decrypt":
            try:
                result = decrypt_text(text)
            except (InvalidToken, ValueError, UnicodeDecodeError):
                message = "Invalid encrypted text. Please check your input."

        else:
            message = "Invalid operation."

    return render_template(
        "encryption.html",
        message=message,
        result=result,
        action=action
    )


if __name__ == "__main__":
    app.run(debug=True)