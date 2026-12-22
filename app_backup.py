from flask import (
    Flask, render_template, request,
    redirect, url_for, session
)
from functools import wraps
from datetime import timedelta
import os
import sqlite3
import re

from database import init_db, register_user, authenticate_user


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
            message = "Password is too long."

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

            return redirect(url_for("home"))

        message = "Invalid email or password."

    if request.args.get("status") == "success":
        message = "Registration successful! Please log in."

    return render_template("login.html", message=message)


# Logout
@app.route("/logout")
def logout():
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
    finally:
        connection.close()

    return render_template("admin.html", users=users)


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
    return render_template("identifying-phishing.html")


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


if __name__ == "__main__":
    app.run(debug=True)