"""Live JIT tests against Keycloak: real group changes, session revocation, drift, MFA audit and device login.

Needs KC_URL, KC_ADMIN_PASSWORD and JIT_CLIENT_SECRET (from bootstrap.py --secrets-file).
"""
import json
import os
import re
import threading
import time
from datetime import timedelta

import pytest
import requests

from igate.jit import JIT, Audit, JITError, utcnow
from igate.keycloak import KCConfig, KeycloakAdmin, whoami
from kc_helpers import (ADMIN_PASS, KC, Browser, admin, create_user, delete_user, enrol_totp, follow, fresh_totp,
                        strong_password)

SECRET = os.environ.get("JIT_CLIENT_SECRET", "")
pytestmark = pytest.mark.skipif(not (ADMIN_PASS and SECRET), reason="set KC_ADMIN_PASSWORD and JIT_CLIENT_SECRET")
CFG = KCConfig(url=KC, service_client_secret=SECRET)


@pytest.fixture
def people():
    made = []

    def make(prefix, groups=(), enrol=True):
        name = f"{prefix}{int(time.time() * 1000) % 10**7}"
        pw = strong_password()
        uid = create_user(name, pw, list(groups))
        made.append(uid)
        secret = None
        if enrol:
            b = Browser()
            _, page = follow(b, b.login_password(name, pw))
            secret = enrol_totp(b, page)
        return {"name": name, "pw": pw, "id": uid, "totp": secret}

    yield make
    for uid in made:
        delete_user(uid)


def group_names(uid):
    return [g["name"] for g in admin("GET", f"/users/{uid}/groups").json()]


def test_jit_grant_expiry_and_session_revocation(people, tmp_path):
    alice, bob = people("alice"), people("bob", groups=["jit-approvers"])
    clock = [utcnow()]
    jit = JIT(KeycloakAdmin(CFG), tmp_path / "jit.db", Audit(tmp_path / "a.jsonl"), clock=lambda: clock[0])

    rid = jit.request(alice["name"], "soc-admins", 15, "CHG-2001 live integration test")
    with pytest.raises(JITError, match="four-eyes"):
        jit.approve(rid, alice["name"])
    jit.approve(rid, bob["name"])
    assert "soc-admins" in group_names(alice["id"])

    # alice signs in while elevated -> she has an SSO session
    b = Browser()
    _, page = follow(b, b.login_password(alice["name"], alice["pw"]))
    follow(b, b.post(page, {"otp": fresh_totp(alice["totp"])}))
    assert admin("GET", f"/users/{alice['id']}/sessions").json()

    clock[0] += timedelta(minutes=16)
    assert jit.reap() == 1
    assert "soc-admins" not in group_names(alice["id"])
    assert admin("GET", f"/users/{alice['id']}/sessions").json() == []     # sessions killed on expiry
    events = [json.loads(line)["event"] for line in (tmp_path / "a.jsonl").read_text().splitlines()]
    assert events == ["jit.request", "jit.approve", "jit.grant", "jit.expire"]


def test_drift_catches_admin_console_changes(people, tmp_path):
    carol = people("carol")
    g = next(x for x in admin("GET", "/groups").json() if x["name"] == "it-ops-admins")
    admin("PUT", f"/users/{carol['id']}/groups/{g['id']}")                  # out-of-band privilege
    jit = JIT(KeycloakAdmin(CFG), tmp_path / "jit.db", Audit(tmp_path / "a.jsonl"))
    assert any(f["user"] == carol["name"] for f in jit.drift())
    jit.drift(remediate=True)
    assert "it-ops-admins" not in group_names(carol["id"])


def test_mfa_audit_flags_accounts_whose_factor_was_removed(people, tmp_path):
    dan = people("dan")
    otp = next(c for c in admin("GET", f"/users/{dan['id']}/credentials").json() if c["type"] == "otp")
    admin("DELETE", f"/users/{dan['id']}/credentials/{otp['id']}")
    jit = JIT(KeycloakAdmin(CFG), tmp_path / "jit.db", Audit(tmp_path / "a.jsonl"))
    assert dan["name"] in [f["user"] for f in jit.mfa_audit()]


def test_device_login_identifies_the_operator(people):
    eve = people("eve")
    enrol_code = __import__("pyotp").TOTP(eve["totp"]).now()
    d = requests.post(f"{CFG.oidc}/auth/device", data={"client_id": "igate-cli", "scope": "openid"}, timeout=10).json()
    # the operator completes sign-in (password + OTP) in a browser
    b = Browser()
    _, page = follow(b, b.s.get(d["verification_uri_complete"], allow_redirects=False, timeout=10))
    if 'name="device_user_code"' in page:                                   # code-entry page
        kind, page = follow(b, b.post(page, {"device_user_code": d["user_code"]}))
    kind, page = follow(b, b.post(page, {"username": eve["name"], "password": eve["pw"], "credentialId": ""}))
    kind, page = follow(b, b.post(page, {"otp": fresh_totp(eve["totp"], enrol_code)}))
    if kind == "page" and 'name="accept"' in page:                          # consent screen, if shown
        follow(b, b.post(page, {"accept": "Yes"}))
    t = requests.post(f"{CFG.oidc}/token", timeout=10, data={
        "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": "igate-cli",
        "device_code": d["device_code"]}).json()
    assert "access_token" in t, t
    assert whoami(CFG, t) == eve["name"]
    forged = dict(t, access_token=t["access_token"][:-4] + "AAAA")
    with pytest.raises(PermissionError):
        whoami(CFG, forged)
