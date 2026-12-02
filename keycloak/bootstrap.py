#!/usr/bin/env python3
"""IdentityGate Keycloak bootstrap (idempotent, safe to re-run).

1. Imports keycloak/realm-lab.json if the `lab` realm does not exist yet.
2. Builds the `browser-mfa` login flow: a copy of Keycloak's browser flow whose second-factor step
   accepts WebAuthn (security key / passkey) or TOTP, and binds it as the realm's browser flow.
   (Built through the admin API: Keycloak 26 does not reliably import hand-written nested flows.)
3. Writes the generated client secrets to a 0600 env file for oauth2-proxy and the JIT service.
4. Optionally creates users with a temporary password (changed at first login, then MFA enrolment).

  KC_URL=https://id.lab.internal KC_ADMIN_PASSWORD=... ./keycloak/bootstrap.py --secrets-file .secrets/keycloak.env
  ./keycloak/bootstrap.py --create-user alice --groups soc-analysts
"""
from __future__ import annotations

import argparse
import json
import os
import secrets
import sys
from pathlib import Path
from urllib.parse import quote

import requests

KC = os.environ.get("KC_URL", "http://localhost:8080").rstrip("/")
REALM = "lab"
FLOW = "browser-mfa"
HERE = Path(__file__).resolve().parent
VERIFY = os.environ.get("KC_CA_BUNDLE", True)


class Admin:
    def __init__(self):
        r = requests.post(f"{KC}/realms/master/protocol/openid-connect/token", verify=VERIFY, timeout=15, data={
            "grant_type": "password", "client_id": "admin-cli",
            "username": os.environ.get("KC_ADMIN_USER", "admin"), "password": os.environ["KC_ADMIN_PASSWORD"]})
        r.raise_for_status()
        self.h = {"Authorization": f"Bearer {r.json()['access_token']}"}

    def __call__(self, method: str, path: str, ok=(200, 201, 204), **kw):
        r = requests.request(method, f"{KC}/admin/realms{path}", headers=self.h, verify=VERIFY, timeout=15, **kw)
        if r.status_code not in ok:
            raise RuntimeError(f"{method} {path} -> {r.status_code}: {r.text[:300]}")
        return r


def ensure_realm(api: Admin) -> None:
    if api("GET", f"/{REALM}", ok=(200, 404)).status_code == 200:
        print(f"realm '{REALM}' exists")
        return
    api("POST", "", json=json.loads((HERE / "realm-lab.json").read_text()))
    print(f"realm '{REALM}' imported")


def ensure_mfa_flow(api: Admin) -> None:
    base = f"/{REALM}/authentication"
    flows = {f["alias"] for f in api("GET", f"{base}/flows").json()}
    if FLOW not in flows:
        api("POST", f"{base}/flows/browser/copy", json={"newName": FLOW})
        print(f"flow '{FLOW}' created from built-in browser flow")

    def execs():
        return api("GET", f"{base}/flows/{FLOW}/executions").json()

    cond = next(e for e in execs() if e.get("displayName", "").endswith("Conditional OTP"))
    sub_alias, level = cond["displayName"], cond["level"] + 1
    # children of the Conditional OTP subflow follow it in the listing, one level deeper
    listing = execs()
    start = next(i for i, e in enumerate(listing) if e["id"] == cond["id"])
    children = []
    for e in listing[start + 1:]:
        if e["level"] < level:
            break
        if e["level"] == level:
            children.append(e)
    if not any(e.get("providerId") == "webauthn-authenticator" for e in children):
        api("POST", f"{base}/flows/{quote(sub_alias)}/executions/execution", json={"provider": "webauthn-authenticator"})
        print("added WebAuthn as a second factor")
    for e in execs():
        if e["level"] == level and e.get("providerId") in ("auth-otp-form", "webauthn-authenticator") \
                and e["requirement"] != "ALTERNATIVE":
            e["requirement"] = "ALTERNATIVE"
            api("PUT", f"{base}/flows/{FLOW}/executions", json=e)
    realm = api("GET", f"/{REALM}").json()
    if realm.get("browserFlow") != FLOW:
        realm["browserFlow"] = FLOW
        api("PUT", f"/{REALM}", json=realm)
        print(f"browser flow set to '{FLOW}'")


def client_secret(api: Admin, client_id: str) -> str:
    c = api("GET", f"/{REALM}/clients", params={"clientId": client_id}).json()[0]
    return api("GET", f"/{REALM}/clients/{c['id']}/client-secret").json()["value"]


def write_secrets(api: Admin, path: Path) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    cookie = secrets.token_urlsafe(24)[:32]
    path.write_text(f"OAUTH2_PROXY_CLIENT_SECRET={client_secret(api, 'ops-portal')}\n"
                    f"OAUTH2_PROXY_COOKIE_SECRET={cookie}\n"
                    f"JIT_CLIENT_SECRET={client_secret(api, 'jit-service')}\n")
    os.chmod(path, 0o600)
    print(f"client secrets written to {path} (mode 600)")


def create_user(api: Admin, username: str, groups: list[str]) -> None:
    temp = "Tmp-" + secrets.token_urlsafe(14) + "7aA"
    api("POST", f"/{REALM}/users", json={
        "username": username, "enabled": True, "groups": groups, "requiredActions": ["UPDATE_PASSWORD"],
        "credentials": [{"type": "password", "value": temp, "temporary": True}]})
    print(f"user '{username}' created in {groups or 'no groups'}; temporary password: {temp}")
    print("  (share it out of band; the user must change it and enrol MFA at first login)")


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--secrets-file", type=Path)
    ap.add_argument("--create-user")
    ap.add_argument("--groups", default="", help="comma-separated group names")
    args = ap.parse_args()
    if "KC_ADMIN_PASSWORD" not in os.environ:
        print("Set KC_ADMIN_PASSWORD (and KC_URL).", file=sys.stderr)
        return 2
    api = Admin()
    ensure_realm(api)
    ensure_mfa_flow(api)
    if args.secrets_file:
        write_secrets(api, args.secrets_file)
    if args.create_user:
        create_user(api, args.create_user, [g for g in args.groups.split(",") if g])
    return 0


if __name__ == "__main__":
    sys.exit(main())
