"""Live tests: prove the realm configuration enforces what the README claims.

Run against a Keycloak with keycloak/realm-lab.json imported:
  KC_URL=http://localhost:8080 KC_ADMIN_PASSWORD=... pytest tests/integration -v
"""
import time

import pytest
import requests

from kc_helpers import (ADMIN_PASS, KC, REALM, Browser, admin, create_user, delete_user, enrol_totp, follow,
                        fresh_totp, strong_password)

pytestmark = pytest.mark.skipif(not ADMIN_PASS, reason="set KC_URL and KC_ADMIN_PASSWORD to run live tests")


@pytest.fixture
def user():
    created = []

    def make(prefix="u", groups=None):
        name = f"{prefix}{int(time.time() * 1000) % 10**8}"
        pw = strong_password()
        uid = create_user(name, pw, groups)
        created.append(uid)
        return name, pw, uid

    yield make
    for uid in created:
        delete_user(uid)


def test_password_policy_rejects_weak_passwords():
    r = admin("POST", "/users", json={"username": "weakling", "enabled": True,
                                      "credentials": [{"type": "password", "value": "Password1", "temporary": False}]})
    assert r.status_code == 400 and "invalidPassword" in r.text
    leftover = admin("GET", "/users", params={"username": "weakling", "exact": "true"}).json()
    for u in leftover:
        delete_user(u["id"])


def test_new_users_must_enrol_mfa_and_cannot_skip_it(user):
    name, pw, _ = user()
    b = Browser()
    kind, page = follow(b, b.login_password(name, pw))
    assert kind == "page", "password alone must not complete login"
    assert "totp" in page.lower(), "first login must force TOTP enrolment"
    enrol_totp(b, page)


def test_second_factor_required_on_every_new_session(user):
    name, pw, _ = user()
    b = Browser()
    _, page = follow(b, b.login_password(name, pw))
    secret = enrol_totp(b, page)
    first_code = __import__("pyotp").TOTP(secret).now()

    b2 = Browser()                                   # new browser = no SSO cookie
    kind, page = follow(b2, b2.login_password(name, pw))
    assert kind == "page" and 'name="otp"' in page, "returning user must be asked for OTP"
    kind, page = follow(b2, b2.post(page, {"otp": "000000"}))
    assert kind == "page" and ("invalid" in page.lower()), "wrong OTP must be rejected"
    kind, code = follow(b2, b2.post(page, {"otp": fresh_totp(secret, first_code)}))
    assert kind == "code" and code


def test_password_grant_cannot_bypass_mfa(user):
    name, pw, _ = user()
    r = requests.post(f"{KC}/realms/{REALM}/protocol/openid-connect/token",
                      data={"grant_type": "password", "client_id": "ops-portal", "username": name, "password": pw},
                      timeout=10)
    assert r.status_code in (400, 401) and r.json()["error"] in ("unauthorized_client", "invalid_client")


def test_brute_force_lockout(user):
    name, _, uid = user()
    for _ in range(5):
        follow(b := Browser(), b.login_password(name, "Wrong-Password-1234"))
    status = admin("GET", f"/attack-detection/brute-force/users/{uid}").json()
    # Rapid failures trip quick-login detection before the 5-failure threshold; either way the account locks.
    assert status["disabled"] is True and status["numFailures"] >= 1


def test_groups_and_roles(user):
    name, _, uid = user(groups=["soc-analysts"])
    groups = [g["name"] for g in admin("GET", f"/users/{uid}/groups").json()]
    roles = [r["name"] for r in admin("GET", f"/users/{uid}/role-mappings/realm/composite").json()]
    assert groups == ["soc-analysts"] and "analyst" in roles and "admin" not in roles
    priv = [g for g in admin("GET", "/groups", params={"briefRepresentation": "false"}).json()
            if g.get("attributes", {}).get("privileged") == ["true"]]
    assert {g["name"] for g in priv} == {"soc-admins", "it-ops-admins"}
