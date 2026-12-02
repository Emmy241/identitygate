"""Thin Keycloak clients: a service-account admin client (jit-service) and OIDC device login (igate-cli)."""
from __future__ import annotations

import json
import os
import stat
import time
from dataclasses import dataclass
from pathlib import Path

import requests


@dataclass
class KCConfig:
    url: str
    realm: str = "lab"
    service_client_id: str = "jit-service"
    service_client_secret: str = ""
    cli_client_id: str = "igate-cli"
    verify: bool | str = True

    @property
    def oidc(self) -> str:
        return f"{self.url}/realms/{self.realm}/protocol/openid-connect"


class KeycloakAdmin:
    """Least-privilege admin client: the jit-service account holds manage-users, view-users and query-groups only."""

    def __init__(self, cfg: KCConfig):
        self.cfg = cfg
        self._token, self._exp = "", 0.0

    def _auth(self) -> dict:
        if time.time() > self._exp - 30:
            r = requests.post(f"{self.cfg.oidc}/token", verify=self.cfg.verify, timeout=15, data={
                "grant_type": "client_credentials", "client_id": self.cfg.service_client_id,
                "client_secret": self.cfg.service_client_secret})
            r.raise_for_status()
            body = r.json()
            self._token, self._exp = body["access_token"], time.time() + body["expires_in"]
        return {"Authorization": f"Bearer {self._token}"}

    def _req(self, method: str, path: str, **kw) -> requests.Response:
        r = requests.request(method, f"{self.cfg.url}/admin/realms/{self.cfg.realm}{path}", headers=self._auth(),
                             verify=self.cfg.verify, timeout=15, **kw)
        r.raise_for_status()
        return r

    def user(self, username: str) -> dict | None:
        users = self._req("GET", "/users", params={"username": username, "exact": "true"}).json()
        return users[0] if users else None

    def users(self) -> list[dict]:
        return self._req("GET", "/users", params={"max": 1000, "briefRepresentation": "false"}).json()

    def credentials(self, user_id: str) -> list[dict]:
        return self._req("GET", f"/users/{user_id}/credentials").json()

    def group(self, name: str) -> dict | None:
        for g in self._req("GET", "/groups", params={"search": name, "exact": "true", "briefRepresentation": "false"}).json():
            if g["name"] == name:
                return g
        return None

    def groups(self) -> list[dict]:
        return self._req("GET", "/groups", params={"briefRepresentation": "false"}).json()

    def members(self, group_id: str) -> list[dict]:
        return self._req("GET", f"/groups/{group_id}/members", params={"max": 1000}).json()

    def user_groups(self, user_id: str) -> list[str]:
        return [g["name"] for g in self._req("GET", f"/users/{user_id}/groups").json()]

    def add_to_group(self, user_id: str, group_id: str) -> None:
        self._req("PUT", f"/users/{user_id}/groups/{group_id}")

    def remove_from_group(self, user_id: str, group_id: str) -> None:
        self._req("DELETE", f"/users/{user_id}/groups/{group_id}")

    def logout(self, user_id: str) -> None:
        """End all sessions so refreshed tokens drop the removed privilege immediately."""
        self._req("POST", f"/users/{user_id}/logout")


# ---------------------------------------------------------------- operator identity (device login)
TOKEN_FILE = Path(os.environ.get("IGATE_TOKEN_FILE", Path.home() / ".igate" / "token.json"))


def device_login(cfg: KCConfig, show=print) -> dict:
    """OIDC device authorization grant: the operator signs in (password + MFA) in a browser."""
    r = requests.post(f"{cfg.oidc}/auth/device", data={"client_id": cfg.cli_client_id, "scope": "openid"},
                      verify=cfg.verify, timeout=15)
    r.raise_for_status()
    d = r.json()
    show(f"Open {d['verification_uri_complete']} and sign in (code {d['user_code']}).")
    deadline = time.time() + d["expires_in"]
    while time.time() < deadline:
        time.sleep(d.get("interval", 5))
        t = requests.post(f"{cfg.oidc}/token", verify=cfg.verify, timeout=15, data={
            "grant_type": "urn:ietf:params:oauth:grant-type:device_code", "client_id": cfg.cli_client_id,
            "device_code": d["device_code"]})
        if t.status_code == 200:
            save_token(t.json())
            return t.json()
        if t.json().get("error") not in ("authorization_pending", "slow_down"):
            raise RuntimeError(f"device login failed: {t.json()}")
    raise TimeoutError("device login expired")


def save_token(token: dict) -> None:
    TOKEN_FILE.parent.mkdir(parents=True, exist_ok=True)
    TOKEN_FILE.write_text(json.dumps(token))
    os.chmod(TOKEN_FILE, stat.S_IRUSR | stat.S_IWUSR)


def whoami(cfg: KCConfig, token: dict | None = None) -> str:
    """Resolve the operator from Keycloak's userinfo endpoint, so a cached or edited token file cannot
    impersonate someone else: Keycloak validates the token on every call."""
    token = token or json.loads(TOKEN_FILE.read_text())
    r = requests.get(f"{cfg.oidc}/userinfo", headers={"Authorization": f"Bearer {token['access_token']}"},
                     verify=cfg.verify, timeout=15)
    if r.status_code == 401:
        raise PermissionError("session expired - run `igate login` again")
    r.raise_for_status()
    return r.json()["preferred_username"]
