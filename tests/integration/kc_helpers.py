"""Helpers for live tests against a running Keycloak with the `lab` realm imported."""
from __future__ import annotations

import base64
import html
import os
import re
import secrets
import time
from urllib.parse import parse_qs, urljoin, urlparse

import pyotp
import requests

KC = os.environ.get("KC_URL", "http://localhost:8080")
ADMIN_USER = os.environ.get("KC_ADMIN_USER", "admin")
ADMIN_PASS = os.environ.get("KC_ADMIN_PASSWORD", "")
REALM = "lab"
REDIRECT = "https://portal.lab.internal/oauth2/callback"


def admin_token() -> str:
    r = requests.post(f"{KC}/realms/master/protocol/openid-connect/token",
                      data={"grant_type": "password", "client_id": "admin-cli",
                            "username": ADMIN_USER, "password": ADMIN_PASS}, timeout=10)
    r.raise_for_status()
    return r.json()["access_token"]


def admin(method: str, path: str, **kw) -> requests.Response:
    return requests.request(method, f"{KC}/admin/realms/{REALM}{path}",
                            headers={"Authorization": f"Bearer {admin_token()}"}, timeout=10, **kw)


def strong_password() -> str:
    return "Lab-" + secrets.token_urlsafe(12) + "9aA"


def create_user(username: str, password: str, groups: list[str] | None = None) -> str:
    r = admin("POST", "/users", json={"username": username, "enabled": True, "firstName": username,
                                      "lastName": "Test", "email": f"{username}@lab.internal", "emailVerified": True,
                                      "credentials": [{"type": "password", "value": password, "temporary": False}],
                                      "groups": groups or []})
    if r.status_code != 201:
        raise RuntimeError(f"create_user {username}: {r.status_code} {r.text}")
    return r.headers["Location"].rsplit("/", 1)[-1]


def delete_user(user_id: str) -> None:
    admin("DELETE", f"/users/{user_id}")


def _form_action(page: str) -> str:
    m = re.search(r'<form[^>]+action="([^"]+)"', page)
    if not m:
        raise AssertionError("no form on page:\n" + page[:2000])
    return urljoin(KC + "/", html.unescape(m.group(1)))


class _PlainHttpSession(requests.Session):
    """Keycloak marks its cookies Secure. For plain-HTTP test instances, clear the flag before
    each request so the cookies are sent back (a real browser over HTTPS needs no such help)."""

    def request(self, *args, **kwargs):
        for c in self.cookies:
            c.secure = False
        return super().request(*args, **kwargs)


class Browser:
    """Drives the Keycloak browser flow with plain HTTP (no JavaScript needed for password/TOTP)."""

    def __init__(self):
        self.s = _PlainHttpSession() if KC.startswith("http://") else requests.Session()

    def start(self) -> str:
        r = self.s.get(f"{KC}/realms/{REALM}/protocol/openid-connect/auth",
                       params={"client_id": "ops-portal", "redirect_uri": REDIRECT, "response_type": "code",
                               "scope": "openid", "code_challenge": "E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM",
                               "code_challenge_method": "S256", "state": "t", "nonce": "n"}, timeout=10)
        return r.text

    def post(self, page: str, data: dict) -> requests.Response:
        return self.s.post(_form_action(page), data=data, allow_redirects=False, timeout=10)

    def login_password(self, username: str, password: str) -> requests.Response:
        return self.post(self.start(), {"username": username, "password": password, "credentialId": ""})


def follow(b: Browser, r: requests.Response) -> tuple[str, str]:
    """Return ('code', code) if login finished, else ('page', html)."""
    while r.status_code in (301, 302, 303):
        loc = r.headers["Location"]
        if loc.startswith(REDIRECT):
            return "code", parse_qs(urlparse(loc).query)["code"][0]
        r = b.s.get(loc, allow_redirects=False, timeout=10)
    return "page", r.text


def totp_secret_from_setup(page: str) -> str:
    """Keycloak's setup form carries the raw secret; authenticator apps use its base32 encoding."""
    m = re.search(r'name="totpSecret" value="([^"]+)"', page)
    if not m:
        raise AssertionError("TOTP setup page without a secret:\n" + page[:3000])
    return base64.b32encode(html.unescape(m.group(1)).encode()).decode()


def enrol_totp(b: Browser, page: str) -> str:
    secret = totp_secret_from_setup(page)
    hidden = dict(re.findall(r'<input type="hidden" id="[^"]*" name="([^"]+)" value="([^"]*)"', page))
    data = {**hidden, "totp": pyotp.TOTP(secret).now(), "userLabel": "test-device"}
    kind, _ = follow(b, b.post(page, data))
    assert kind == "code", "TOTP enrolment did not complete login"
    return secret


def fresh_totp(secret: str, last: str | None = None) -> str:
    """Codes are single-use (otpPolicyCodeReusable=false): wait for the next window if needed."""
    code = pyotp.TOTP(secret).now()
    while code == last:
        time.sleep(2)
        code = pyotp.TOTP(secret).now()
    return code
