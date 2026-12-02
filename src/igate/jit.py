"""Just-in-time privileged access on top of Keycloak groups.

Privileged groups are marked in Keycloak itself (group attributes privileged=true, jit_max_minutes=N),
so the policy lives with the identity data. Nobody holds standing membership except the break-glass
accounts listed in config. Access is requested, approved by a different person in jit-approvers,
granted for a bounded time, then removed automatically with sessions revoked. Every step is written
to an append-only JSON audit log that Wazuh ingests.
"""
from __future__ import annotations

import json
import sqlite3
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path

APPROVER_GROUP = "jit-approvers"
MIN_REASON = 10


class JITError(Exception):
    pass


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(microsecond=0)


def iso(dt: datetime) -> str:
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


class Audit:
    def __init__(self, path: Path):
        self.path = path
        path.parent.mkdir(parents=True, exist_ok=True)

    def __call__(self, event: str, outcome: str = "success", **fields) -> dict:
        rec = {"timestamp": iso(utcnow()), "app": "identitygate", "event": event, "outcome": outcome, **fields}
        with self.path.open("a") as fh:
            fh.write(json.dumps(rec, sort_keys=True) + "\n")
        return rec


SCHEMA = """CREATE TABLE IF NOT EXISTS requests (
  id TEXT PRIMARY KEY, requester TEXT, user_id TEXT, grp TEXT, group_id TEXT, minutes INTEGER, reason TEXT,
  status TEXT, created_at TEXT, decided_by TEXT, decided_at TEXT, decision_note TEXT, expires_at TEXT, ended_at TEXT)"""


class JIT:
    def __init__(self, kc, db: Path, audit: Audit, break_glass: set[str] | None = None, clock=utcnow):
        self.kc, self.audit, self.clock = kc, audit, clock
        self.break_glass = break_glass or set()
        self.db = sqlite3.connect(db)
        self.db.row_factory = sqlite3.Row
        self.db.execute(SCHEMA)

    # ------------------------------------------------------------ helpers
    def _privileged(self, name: str) -> tuple[dict, int]:
        g = self.kc.group(name)
        attrs = (g or {}).get("attributes", {})
        if not g or attrs.get("privileged") != ["true"]:
            raise JITError(f"'{name}' is not a JIT-managed privileged group")
        return g, int(attrs.get("jit_max_minutes", ["60"])[0])

    def _has_mfa(self, user_id: str) -> bool:
        return any(c["type"] in ("otp", "webauthn", "webauthn-passwordless") for c in self.kc.credentials(user_id))

    def _get(self, rid: str) -> sqlite3.Row:
        row = self.db.execute("SELECT * FROM requests WHERE id=?", (rid,)).fetchone()
        if not row:
            raise JITError(f"no request {rid}")
        return row

    def active(self) -> list[sqlite3.Row]:
        return self.db.execute("SELECT * FROM requests WHERE status='approved'").fetchall()

    def list(self, status: str | None = None) -> list[sqlite3.Row]:
        q, p = ("SELECT * FROM requests WHERE status=? ORDER BY created_at", (status,)) if status else \
               ("SELECT * FROM requests ORDER BY created_at", ())
        return self.db.execute(q, p).fetchall()

    # ------------------------------------------------------------ lifecycle
    def request(self, requester: str, group: str, minutes: int, reason: str) -> str:
        g, max_min = self._privileged(group)
        user = self.kc.user(requester)
        problems = []
        if not user or not user.get("enabled"):
            problems.append("requester unknown or disabled")
        elif not self._has_mfa(user["id"]):
            problems.append("requester has no MFA credential enrolled")
        if not 1 <= minutes <= max_min:
            problems.append(f"duration must be 1-{max_min} minutes for {group}")
        if len(reason.strip()) < MIN_REASON:
            problems.append(f"reason must be at least {MIN_REASON} characters (ticket ID + purpose)")
        if user and self.db.execute("SELECT 1 FROM requests WHERE requester=? AND grp=? AND status IN ('pending','approved')",
                                    (requester, group)).fetchone():
            problems.append("an open request or active grant already exists")
        if problems:
            self.audit("jit.request", "denied", requester=requester, group=group, minutes=minutes, reason=reason,
                       detail="; ".join(problems))
            raise JITError("; ".join(problems))
        rid = uuid.uuid4().hex[:8]
        self.db.execute("INSERT INTO requests(id,requester,user_id,grp,group_id,minutes,reason,status,created_at) "
                        "VALUES (?,?,?,?,?,?,?,'pending',?)",
                        (rid, requester, user["id"], group, g["id"], minutes, reason.strip(), iso(self.clock())))
        self.db.commit()
        self.audit("jit.request", request_id=rid, requester=requester, group=group, minutes=minutes, reason=reason)
        return rid

    def approve(self, rid: str, approver: str, note: str = "") -> str:
        r = self._get(rid)
        if r["status"] != "pending":
            raise JITError(f"request {rid} is {r['status']}")
        if approver == r["requester"]:
            self.audit("jit.approve", "denied", request_id=rid, requester=r["requester"], approver=approver,
                       group=r["grp"], detail="self-approval attempted")
            raise JITError("requesters cannot approve their own access (four-eyes rule)")
        appr = self.kc.user(approver)
        if not appr or APPROVER_GROUP not in self.kc.user_groups(appr["id"]):
            self.audit("jit.approve", "denied", request_id=rid, requester=r["requester"], approver=approver,
                       group=r["grp"], detail=f"approver not in {APPROVER_GROUP}")
            raise JITError(f"{approver} is not in {APPROVER_GROUP}")
        now = self.clock()
        expires = now + timedelta(minutes=r["minutes"])
        self.kc.add_to_group(r["user_id"], r["group_id"])
        self.db.execute("UPDATE requests SET status='approved', decided_by=?, decided_at=?, decision_note=?, expires_at=? "
                        "WHERE id=?", (approver, iso(now), note, iso(expires), rid))
        self.db.commit()
        self.audit("jit.grant", request_id=rid, requester=r["requester"], approver=approver, group=r["grp"],
                   minutes=r["minutes"], expires_at=iso(expires), reason=r["reason"])
        return iso(expires)

    def deny(self, rid: str, approver: str, note: str) -> None:
        r = self._get(rid)
        if r["status"] != "pending":
            raise JITError(f"request {rid} is {r['status']}")
        self.db.execute("UPDATE requests SET status='denied', decided_by=?, decided_at=?, decision_note=? WHERE id=?",
                        (approver, iso(self.clock()), note, rid))
        self.db.commit()
        self.audit("jit.deny", request_id=rid, requester=r["requester"], approver=approver, group=r["grp"], note=note)

    def _end(self, r: sqlite3.Row, status: str, event: str, actor: str) -> None:
        try:
            self.kc.remove_from_group(r["user_id"], r["group_id"])
            self.kc.logout(r["user_id"])
        except Exception as exc:  # never leave a silent standing privilege
            self.audit(event, "failure", request_id=r["id"], requester=r["requester"], group=r["grp"],
                       actor=actor, detail=f"removal failed: {exc}")
            raise
        self.db.execute("UPDATE requests SET status=?, ended_at=? WHERE id=?", (status, iso(self.clock()), r["id"]))
        self.db.commit()
        self.audit(event, request_id=r["id"], requester=r["requester"], group=r["grp"], actor=actor)

    def revoke(self, rid: str, actor: str) -> None:
        r = self._get(rid)
        if r["status"] != "approved":
            raise JITError(f"request {rid} is {r['status']}")
        self._end(r, "revoked", "jit.revoke", actor)

    def reap(self) -> int:
        """Remove expired grants. Run every minute (systemd timer)."""
        now = iso(self.clock())
        expired = [r for r in self.active() if r["expires_at"] <= now]
        for r in expired:
            self._end(r, "expired", "jit.expire", "system")
        return len(expired)

    # ------------------------------------------------------------ continuous assurance
    def drift(self, remediate: bool = False) -> list[dict]:
        """Privileged-group members with no active grant and not break-glass = added outside JIT."""
        covered = {(r["requester"], r["grp"]) for r in self.active()}
        findings = []
        for g in self.kc.groups():
            if g.get("attributes", {}).get("privileged") != ["true"]:
                continue
            for m in self.kc.members(g["id"]):
                u = m["username"]
                if (u, g["name"]) in covered or u in self.break_glass:
                    continue
                if remediate:
                    self.kc.remove_from_group(m["id"], g["id"])
                    self.kc.logout(m["id"])
                findings.append(self.audit("jit.drift", "remediated" if remediate else "detected",
                                           user=u, group=g["name"],
                                           detail="privileged membership without an active JIT grant"))
        return findings

    def mfa_audit(self) -> list[dict]:
        """Enabled accounts with neither a second factor nor pending enrolment."""
        out = []
        for u in self.kc.users():
            if not u.get("enabled") or u["username"].startswith("service-account-"):
                continue
            if "CONFIGURE_TOTP" in u.get("requiredActions", []) or self._has_mfa(u["id"]):
                continue
            out.append(self.audit("iam.mfa_missing", "detected", user=u["username"],
                                  detail="enabled account without OTP/WebAuthn and no pending enrolment"))
        return out
