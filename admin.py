import secrets
from flask import (
    Blueprint, abort, flash, g, redirect, render_template,
    request, session, url_for
)
from mysql.connector import IntegrityError, errorcode
from database.connection import DatabaseConnection

admin = Blueprint("admin", __name__, url_prefix="/admin")


@admin.before_request
def require_admin():
    user_id = session.get("id")
    if not user_id:
        return redirect(url_for("login"))

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute(
                """SELECT USERID AS id, USERNAME AS Name,
                EMAIL AS email, PHONE AS phone
                FROM USERS WHERE USERID = %s
                AND ROLE = 'ADMIN' AND IS_ACTIVE = TRUE
                AND IS_VERIFIED = TRUE""",
                (user_id,),
            )
            # g is Flask's per-request storage.
            g.admin_user = cursor.fetchone()

    if g.admin_user is None:
        abort(403)

    if request.method == "POST":
        # CSRF: compare the token in the session with the one submitted in the form.
        expected = session.get("admin_csrf", "")
        submitted = request.form.get("csrf_token", "")
        if not expected or not secrets.compare_digest(
            expected.encode("utf-8"), submitted.encode("utf-8")
        ):
            abort(400, description="Reload the dashboard and try again")


@admin.get("/")
def dashboard():
    if "admin_csrf" not in session:
        session["admin_csrf"] = secrets.token_urlsafe(32)

    with DatabaseConnection() as connection:
        with connection.cursor(dictionary=True) as cursor:
            cursor.execute("SELECT NAME AS name FROM CATEGORIES ORDER BY name")
            categories = cursor.fetchall()

    return render_template(
        "admin/dashboard.html",
        profile=g.admin_user,
        csrf_token=session["admin_csrf"],
        categories=categories,
    )


@admin.post("/categories")
def add_category():
    name = request.form.get("category_name", "").strip()
    if not name or len(name) > 50:
        flash("Enter a category name up to 50 characters", "warning")
        return redirect(url_for("admin.dashboard"))

    try:
        with DatabaseConnection() as connection:
            with connection.cursor() as cursor:
                cursor.execute(
                    "INSERT INTO CATEGORIES (NAME) VALUES (%s)",
                    (name,),
                )
            connection.commit()
    except IntegrityError as error:
        if error.errno != errorcode.ER_DUP_ENTRY:
            raise
        flash("That category already exists.", "warning")
    else:
        flash(f"Category added: {name}", "success")

    return redirect(url_for("admin.dashboard"))


@admin.post("/profile")
def update_profile():
    name = request.form.get("name", "").strip()
    phone = request.form.get("phone", "").strip()
    if not name or len(name) > 50 or len(phone) > 20:
        flash("Enter a name up to 50 characters and phone up to 20", "warning")
        return redirect(url_for("admin.dashboard"))

    with DatabaseConnection() as connection:
        with connection.cursor() as cursor:
            cursor.execute(
                """UPDATE USERS SET USERNAME = %s, PHONE = %s
                WHERE USERID = %s AND ROLE = 'ADMIN'
                AND IS_ACTIVE = TRUE AND IS_VERIFIED = TRUE""",
                (name, phone or None, g.admin_user["id"]),
            )
        connection.commit()

    session["name"] = name
    flash("Profile Updated.", "success")
    return redirect(url_for("admin.dashboard"))
