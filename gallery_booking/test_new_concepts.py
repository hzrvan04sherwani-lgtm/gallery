import re

import pytest

from app import create_app
from test_app import config, login


def make_client(config, **switches):
    config.update(switches)
    return create_app(config).test_client()


def get_token(client, url):
    page = client.get(url).data.decode()
    return re.search(r'name="csrf_token" value="([^"]+)"', page).group(1)


@pytest.mark.parametrize("switch, expected", [("off", 302), ("on", 400)])
def test_csrf(config, switch, expected):
    client = make_client(config, CSRF_PROTECTION=switch)
    data = {"username": "alice", "password": "AlicePass123"}
    if switch == "on":
        data["csrf_token"] = get_token(client, "/login")
    client.post("/login", data=data)
    assert client.post("/cancel/1").status_code == expected


def test_csrf_valid_token_is_accepted(config):
    client = make_client(config, CSRF_PROTECTION="on")
    token = get_token(client, "/login")
    client.post("/login", data={"username": "alice", "password": "AlicePass123", "csrf_token": token})
    token = get_token(client, "/bookings")
    assert client.post("/cancel/1", data={"csrf_token": token}).status_code == 302


@pytest.mark.parametrize("switch, expected", [("off", None), ("on", "DENY")])
def test_security_headers(config, switch, expected):
    client = make_client(config, SECURITY_HEADERS=switch)
    headers = client.get("/login").headers
    assert headers.get("X-Frame-Options") == expected
    policy = headers.get("Content-Security-Policy", "")
    assert ("frame-ancestors 'none'" in policy) == (switch == "on")
    assert ("script-src 'self'" in policy) == (switch == "on")


@pytest.mark.parametrize("switch, sixth", [("off", 401), ("on", 429)])
def test_rate_limit(config, switch, sixth):
    client = make_client(config, RATE_LIMIT=switch)
    codes = [login(client, "alice", "WrongPass123").status_code for _ in range(6)]
    assert codes == [401] * 5 + [sixth]
