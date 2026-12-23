import logging
import os
import re
import sqlite3
from datetime import date, datetime, timedelta
from functools import wraps

from cryptography.fernet import Fernet
from dotenv import load_dotenv
from flask import Flask, abort, flash, redirect, render_template, request, session, url_for
from flask_limiter import Limiter
from flask_limiter.util import get_remote_address
from flask_wtf.csrf import CSRFProtect
from werkzeug.exceptions import HTTPException
from werkzeug.security import check_password_hash

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
SLOTS = ["10:00", "12:00", "14:00", "16:00"]
limiter = Limiter(get_remote_address, storage_uri="memory://")


def create_app(overrides=None):
    load_dotenv(os.path.join(BASE_DIR, ".env"))
    settings = dict(os.environ)
    settings.update(overrides or {})

    for name in ["SECRET_KEY", "PORTAL_DATA_KEY"]:
        if not settings.get(name):
            raise RuntimeError("Missing key in .env: " + name)

    app = Flask(__name__)
    app.config.update(
        SECRET_KEY=settings["SECRET_KEY"],
        DATABASE=settings.get("DATABASE", os.path.join(BASE_DIR, "gallery.db")),
        SESSION_COOKIE_HTTPONLY=True,
        SESSION_COOKIE_SAMESITE="Lax",
        PERMANENT_SESSION_LIFETIME=timedelta(minutes=15),
        WTF_CSRF_ENABLED=settings.get("CSRF_PROTECTION", "on") != "off",
        RATELIMIT_ENABLED=settings.get("RATE_LIMIT", "on") != "off",
    )
    headers_on = settings.get("SECURITY_HEADERS", "on") != "off"
    fernet = Fernet(settings["PORTAL_DATA_KEY"])
    limiter.init_app(app)
    CSRFProtect(app)
    logging.basicConfig(level=logging.INFO)

    def query(sql, values=()):
        connection = sqlite3.connect(app.config["DATABASE"])
        connection.row_factory = sqlite3.Row
        rows = connection.execute(sql, values).fetchall()
        connection.close()
        return rows

    def execute(sql, values=()):
        connection = sqlite3.connect(app.config["DATABASE"])
        cursor = connection.execute(sql, values)
        connection.commit()
        connection.close()
        return cursor.rowcount

    def login_required(role=None):
        def decorator(view):
            @wraps(view)
            def wrapped(*args, **kwargs):
                if "username" not in session:
                    return redirect(url_for("login"))
                if role and session["role"] != role:
                    abort(403)
                return view(*args, **kwargs)
            return wrapped
        return decorator

    @app.after_request
    def add_security_headers(response):
        if headers_on:
            response.headers["X-Frame-Options"] = "DENY"
            response.headers["Content-Security-Policy"] = "script-src 'self'; frame-ancestors 'none'"
        return response

    @app.errorhandler(Exception)
    def handle_error(error):
        code = 500
        if isinstance(error, HTTPException):
            code = error.code
        else:
            app.logger.error("Server error: %s", type(error).__name__)
        return render_template("error.html", code=code), code

    @app.route("/")
    def index():
        if "username" in session:
            return redirect(url_for("bookings"))
        return redirect(url_for("login"))

    @app.route("/login", methods=["GET", "POST"])
    @limiter.limit("5 per minute", methods=["POST"])
    def login():
        if request.method == "GET":
            return render_template("login.html")
        username = request.form.get("username", "")
        password = request.form.get("password", "")
        if re.fullmatch(r"[a-z]{3,20}", username) and re.fullmatch(r".{8,64}", password):
            users = query("SELECT * FROM users WHERE username = ?", (username,))
            if users and check_password_hash(users[0]["password_hash"], password):
                session.clear()
                session.permanent = True
                session["username"] = users[0]["username"]
                session["role"] = users[0]["role"]
                app.logger.info("Login success: %s", username)
                return redirect(url_for("bookings"))
        app.logger.warning("Login failed")
        flash("Wrong username or password.")
        return render_template("login.html"), 401

    @app.route("/logout", methods=["POST"])
    def logout():
        session.clear()
        return redirect(url_for("login"))

    @app.route("/bookings")
    @login_required()
    def bookings():
        sql = ("SELECT bookings.*, rooms.name AS room FROM bookings "
               "JOIN rooms ON rooms.id = bookings.room_id ")
        if session["role"] == "staff":
            rows = query(sql + "ORDER BY slot")
        else:
            rows = query(sql + "WHERE username = ? ORDER BY slot", (session["username"],))
        items = []
        for row in rows:
            item = dict(row)
            item["note"] = fernet.decrypt(row["note"]).decode()
            items.append(item)
        return render_template("bookings.html", bookings=items)

    @app.route("/book", methods=["GET", "POST"])
    @login_required("visitor")
    def book():
        rooms = query("SELECT * FROM rooms ORDER BY name")
        if request.method == "GET":
            return render_template("book.html", rooms=rooms, slots=SLOTS)
        room_id = request.form.get("room_id", "")
        day = request.form.get("day", "")
        time = request.form.get("time", "")
        note = request.form.get("note", "")
        valid = (re.fullmatch(r"[0-9]{1,4}", room_id)
                 and re.fullmatch(r"[0-9]{4}-[0-9]{2}-[0-9]{2}", day)
                 and time in SLOTS
                 and re.fullmatch(r"[A-Za-z0-9 .,!?'-]{0,100}", note))
        if valid:
            try:
                valid = datetime.strptime(day, "%Y-%m-%d").date() >= date.today()
            except ValueError:
                valid = False
        room = query("SELECT * FROM rooms WHERE id = ?", (room_id,)) if valid else []
        if not room:
            flash("Invalid input.")
            return render_template("book.html", rooms=rooms, slots=SLOTS), 400
        slot = day + " " + time
        taken = query("SELECT COUNT(*) FROM bookings WHERE room_id = ? AND slot = ?", (room_id, slot))
        if taken[0][0] >= room[0]["capacity"]:
            flash("That time slot is full.")
            return render_template("book.html", rooms=rooms, slots=SLOTS), 400
        execute("INSERT INTO bookings (username, room_id, slot, note) VALUES (?, ?, ?, ?)",
                (session["username"], room_id, slot, fernet.encrypt(note.encode())))
        app.logger.info("Booking created by %s", session["username"])
        return redirect(url_for("bookings"))

    @app.route("/cancel/<int:booking_id>", methods=["POST"])
    @login_required("visitor")
    def cancel(booking_id):
        deleted = execute("DELETE FROM bookings WHERE id = ? AND username = ?",
                          (booking_id, session["username"]))
        if deleted == 0:
            abort(404)
        app.logger.info("Booking %s cancelled by %s", booking_id, session["username"])
        return redirect(url_for("bookings"))

    @app.route("/rooms", methods=["GET", "POST"])
    @login_required("staff")
    def rooms():
        status = 200
        if request.method == "POST":
            name = request.form.get("name", "")
            capacity = request.form.get("capacity", "")
            if re.fullmatch(r"[A-Za-z0-9 ]{3,30}", name) and re.fullmatch(r"[1-9][0-9]{0,2}", capacity):
                try:
                    execute("INSERT INTO rooms (name, capacity) VALUES (?, ?)", (name, capacity))
                    return redirect(url_for("rooms"))
                except sqlite3.IntegrityError:
                    flash("That room already exists.")
                    status = 400
            else:
                flash("Invalid input.")
                status = 400
        return render_template("rooms.html", rooms=query("SELECT * FROM rooms ORDER BY name")), status

    @app.route("/rooms/delete/<int:room_id>", methods=["POST"])
    @login_required("staff")
    def delete_room(room_id):
        if query("SELECT id FROM bookings WHERE room_id = ?", (room_id,)):
            flash("This room has bookings, so it cannot be deleted.")
        else:
            execute("DELETE FROM rooms WHERE id = ?", (room_id,))
        return redirect(url_for("rooms"))

    return app


if __name__ == "__main__":
    create_app().run(host=os.environ.get("HOST", "127.0.0.1"), port=int(os.environ.get("PORT", "5001")), debug=False)
