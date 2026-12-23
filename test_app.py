import logging
import sqlite3

import pytest
from cryptography.fernet import Fernet

from app import create_app
from init_db import init_db


@pytest.fixture
def config(tmp_path):
    key = Fernet.generate_key().decode()
    path = str(tmp_path / "test.db")
    init_db(path, key)
    return {"SECRET_KEY": "test-secret", "PORTAL_DATA_KEY": key, "DATABASE": path,
            "CSRF_PROTECTION": "off", "SECURITY_HEADERS": "on", "RATE_LIMIT": "off"}


@pytest.fixture
def client(config):
    return create_app(config).test_client()


def login(client, username="alice", password="AlicePass123"):
    return client.post("/login", data={"username": username, "password": password})


def read(config, sql):
    connection = sqlite3.connect(config["DATABASE"])
    rows = connection.execute(sql).fetchall()
    connection.commit()
    connection.close()
    return rows


@pytest.mark.parametrize("name", ["SECRET_KEY", "PORTAL_DATA_KEY"])
def test_missing_key_stops_app(config, name):
    config[name] = ""
    with pytest.raises(RuntimeError):
        create_app(config)


def test_passwords_hashed_and_note_encrypted(config):
    assert read(config, "SELECT password_hash FROM users")[0][0].startswith("pbkdf2:")
    assert b"wheelchair" not in read(config, "SELECT note FROM bookings")[0][0]


def test_login_required(client):
    assert client.get("/bookings").status_code == 302


def test_visitor_sees_only_own_bookings(client):
    login(client)
    page = client.get("/bookings").data
    assert b"wheelchair" in page
    assert b"two friends" not in page


def test_cannot_cancel_someone_elses_booking(client, config):
    login(client)
    assert client.post("/cancel/2").status_code == 404
    assert len(read(config, "SELECT * FROM bookings")) == 2


def test_visitor_gets_403_on_staff_pages(client):
    login(client)
    assert client.get("/rooms").status_code == 403
    assert client.post("/rooms/delete/3").status_code == 403


def test_staff_sees_all_and_manages_rooms(client, config):
    login(client, "sara", "SaraStaff123")
    page = client.get("/bookings").data
    assert b"wheelchair" in page and b"two friends" in page
    client.post("/rooms", data={"name": "New Room", "capacity": "4"})
    client.post("/rooms/delete/3")
    names = [row[0] for row in read(config, "SELECT name FROM rooms")]
    assert "New Room" in names and "Photography" not in names


def test_sql_injection_login_fails(client):
    assert login(client, "alice' OR '1'='1", "anything123").status_code == 401


def test_book_and_reject_bad_input(client, config):
    login(client)
    good = {"room_id": "1", "day": "2099-01-01", "time": "10:00", "note": "Hello"}
    assert client.post("/book", data=good).status_code == 302
    for field, value in [("note", "<script>"), ("day", "2000-01-01"), ("room_id", "99"), ("time", "03:00")]:
        assert client.post("/book", data=dict(good, **{field: value})).status_code == 400
    assert len(read(config, "SELECT * FROM bookings")) == 3


def test_output_is_escaped(client, config):
    read(config, "UPDATE rooms SET name = '<script>x</script>' WHERE id = 1")
    login(client)
    page = client.get("/bookings").data
    assert b"<script>x" not in page
    assert b"&lt;script&gt;x" in page


def test_session_cookie_flags(client):
    cookie = login(client).headers["Set-Cookie"]
    assert "HttpOnly" in cookie and "SameSite=Lax" in cookie and "Expires=" in cookie


def test_error_page_hides_details(client, config):
    assert client.application.debug is False
    login(client)
    read(config, "DROP TABLE bookings")
    response = client.get("/bookings")
    assert response.status_code == 500
    assert b"Traceback" not in response.data and b"sqlite" not in response.data


def test_logs_have_no_passwords_or_notes(client, caplog):
    caplog.set_level(logging.INFO)
    login(client)
    login(client, "alice", "WrongSecret99")
    client.post("/book", data={"room_id": "1", "day": "2099-01-01", "time": "10:00", "note": "PrivateNote"})
    assert "Login success" in caplog.text
    for secret in ["AlicePass123", "WrongSecret99", "PrivateNote"]:
        assert secret not in caplog.text
