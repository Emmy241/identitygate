"""End-to-end: nginx + oauth2-proxy + Keycloak + JIT.

Proves the portal's RBAC and that the admin area opens only during an approved JIT grant and closes
on expiry. Needs PORTAL_URL (nginx in front of oauth2-proxy) plus the variables of the other live tests.
"""
import os
import re
import time
from datetime import timedelta
from urllib.parse import urljoin

import pyotp
import pytest

from igate.jit import JIT, Audit, utcnow
from igate.keycloak import KCConfig, KeycloakAdmin
from kc_helpers import ADMIN_PASS, KC, Browser, create_user, delete_user, enrol_totp, follow, fresh_totp, strong_password

PORTAL = os.environ.get("PORTAL_URL", "")
SECRET = os.environ.get("JIT_CLIENT_SECRET", "")
pytestmark = pytest.mark.skipif(not (PORTAL and ADMIN_PASS and SECRET), reason="set PORTAL_URL and live-test variables")


def portal_get(b: Browser, path: str, creds: dict | None = None):
    """GET a portal page, completing the SSO login (password + OTP) if redirected to Keycloak."""
    r = b.s.get(urljoin(PORTAL, path), allow_redirects=False, timeout=10)
    for _ in range(15):
        if r.status_code not in (301, 302, 303):
            return r
        loc = urljoin(r.url, r.headers["Location"])
        r = b.s.get(loc, allow_redirects=False, timeout=10)
        if creds and r.status_code == 200 and 'name="password"' in r.text:
            r = b.post(r.text, {"username": creds["name"], "password": creds["pw"], "credentialId": ""})
            if r.status_code == 200 and 'name="otp"' in r.text:
                r = b.post(r.text, {"otp": fresh_totp(creds["totp"], creds.get("used"))})
                creds["used"] = pyotp.TOTP(creds["totp"]).now()
    raise AssertionError("redirect loop")


def test_admin_area_needs_live_jit_grant(tmp_path):
    made = []
    try:
        def person(prefix, groups):
            name, pw = f"{prefix}{int(time.time() * 1000) % 10**7}", strong_password()
            uid = create_user(name, pw, groups)
            made.append(uid)
            b = Browser()
            _, page = follow(b, b.login_password(name, pw))
            secret = enrol_totp(b, page)
            return {"name": name, "pw": pw, "id": uid, "totp": secret, "used": pyotp.TOTP(secret).now()}

        alice = person("alice", ["soc-analysts"])
        bob = person("bob", ["jit-approvers"])
        b = Browser()

        r = portal_get(b, "/", alice)
        assert r.status_code == 200 and "ops portal" in r.text            # analyst can use the portal
        r = portal_get(b, "/admin/")
        assert r.status_code == 403 and "Privileged access needed" in r.text, (r.status_code, r.text[:300])

        clock = [utcnow()]
        jit = JIT(KeycloakAdmin(KCConfig(url=KC, service_client_secret=SECRET)), tmp_path / "j.db",
                  Audit(tmp_path / "a.jsonl"), clock=lambda: clock[0])
        rid = jit.request(alice["name"], "soc-admins", 30, "CHG-3001 end-to-end portal test")
        jit.approve(rid, bob["name"])
        time.sleep(3)                                                    # oauth2-proxy cookie refresh window
        r = portal_get(b, "/admin/")
        assert r.status_code == 200 and "Admin area" in r.text

        clock[0] += timedelta(minutes=31)
        assert jit.reap() == 1                                           # removes group + kills sessions
        time.sleep(3)
        r = portal_get(b, "/admin/")
        assert r.status_code != 200 or "Admin area" not in r.text        # back to sign-in or denied
    finally:
        for uid in made:
            delete_user(uid)
