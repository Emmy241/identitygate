"""Unit tests for the JIT policy engine against an in-memory fake Keycloak."""
import json
from datetime import datetime, timedelta, timezone

import pytest

from igate.jit import JIT, Audit, JITError


class FakeKC:
    def __init__(self):
        self.groups_ = {
            "soc-admins": {"id": "g1", "name": "soc-admins", "attributes": {"privileged": ["true"], "jit_max_minutes": ["120"]}},
            "soc-analysts": {"id": "g2", "name": "soc-analysts", "attributes": {}},
            "jit-approvers": {"id": "g3", "name": "jit-approvers", "attributes": {}},
        }
        self.users_ = {}
        self.membership = set()       # (user_id, group_id)
        self.creds = {}
        self.logouts = []
        self.fail_remove = False

    def add_user(self, name, mfa=True, groups=(), enabled=True, required=()):
        uid = f"u-{name}"
        self.users_[name] = {"id": uid, "username": name, "enabled": enabled, "requiredActions": list(required)}
        self.creds[uid] = [{"type": "password"}] + ([{"type": "otp"}] if mfa else [])
        for g in groups:
            self.membership.add((uid, self.groups_[g]["id"]))

    # interface used by JIT
    def group(self, name): return self.groups_.get(name)
    def groups(self): return list(self.groups_.values())
    def user(self, name): return self.users_.get(name)
    def users(self): return list(self.users_.values())
    def credentials(self, uid): return self.creds[uid]
    def user_groups(self, uid): return [g["name"] for g in self.groups_.values() if (uid, g["id"]) in self.membership]
    def members(self, gid): return [u for u in self.users_.values() if (u["id"], gid) in self.membership]
    def add_to_group(self, uid, gid): self.membership.add((uid, gid))
    def logout(self, uid): self.logouts.append(uid)

    def remove_from_group(self, uid, gid):
        if self.fail_remove:
            raise RuntimeError("keycloak unavailable")
        self.membership.discard((uid, gid))


class Clock:
    def __init__(self): self.now = datetime(2026, 12, 3, 9, 0, tzinfo=timezone.utc)
    def __call__(self): return self.now


@pytest.fixture
def env(tmp_path):
    kc, clock = FakeKC(), Clock()
    kc.add_user("alice")
    kc.add_user("bob", groups=["jit-approvers"])
    kc.add_user("carol")
    kc.add_user("dave", mfa=False)
    jit = JIT(kc, tmp_path / "jit.db", Audit(tmp_path / "audit.jsonl"), break_glass={"breakglass"}, clock=clock)
    return kc, jit, clock, tmp_path / "audit.jsonl"


def events(path):
    return [json.loads(line) for line in path.read_text().splitlines()]


REASON = "CHG-1042 rotate indexer certificates"


def test_full_lifecycle_request_approve_expire(env):
    kc, jit, clock, log = env
    rid = jit.request("alice", "soc-admins", 60, REASON)
    assert ("u-alice", "g1") not in kc.membership                 # nothing granted before approval
    expires = jit.approve(rid, "bob")
    assert ("u-alice", "g1") in kc.membership and expires == "2026-12-03T10:00:00Z"
    clock.now += timedelta(minutes=59)
    assert jit.reap() == 0
    clock.now += timedelta(minutes=1)
    assert jit.reap() == 1
    assert ("u-alice", "g1") not in kc.membership and "u-alice" in kc.logouts
    assert [e["event"] for e in events(log)] == ["jit.request", "jit.grant", "jit.expire"]


def test_self_approval_blocked_and_audited(env):
    kc, jit, _, log = env
    kc.add_to_group("u-alice", "g3")                               # even an approver cannot self-approve
    rid = jit.request("alice", "soc-admins", 30, REASON)
    with pytest.raises(JITError, match="four-eyes"):
        jit.approve(rid, "alice")
    assert ("u-alice", "g1") not in kc.membership
    assert events(log)[-1]["outcome"] == "denied" and "self-approval" in events(log)[-1]["detail"]


def test_approver_must_be_in_approver_group(env):
    _, jit, _, _ = env
    rid = jit.request("alice", "soc-admins", 30, REASON)
    with pytest.raises(JITError, match="not in jit-approvers"):
        jit.approve(rid, "carol")


@pytest.mark.parametrize("user,group,minutes,reason,msg", [
    ("alice", "soc-analysts", 30, REASON, "not a JIT-managed"),
    ("alice", "soc-admins", 121, REASON, "1-120 minutes"),
    ("alice", "soc-admins", 30, "because", "at least 10"),
    ("dave", "soc-admins", 30, REASON, "no MFA"),
    ("nobody", "soc-admins", 30, REASON, "unknown"),
])
def test_request_validation(env, user, group, minutes, reason, msg):
    _, jit, _, _ = env
    with pytest.raises(JITError, match=msg):
        jit.request(user, group, minutes, reason)


def test_no_duplicate_open_requests(env):
    _, jit, _, _ = env
    jit.request("alice", "soc-admins", 30, REASON)
    with pytest.raises(JITError, match="already exists"):
        jit.request("alice", "soc-admins", 30, REASON)


def test_revoke_ends_access_early(env):
    kc, jit, _, _ = env
    rid = jit.request("alice", "soc-admins", 60, REASON)
    jit.approve(rid, "bob")
    jit.revoke(rid, "bob")
    assert ("u-alice", "g1") not in kc.membership and jit.list("revoked")[0]["id"] == rid


def test_failed_removal_is_loud_and_retried(env):
    kc, jit, clock, log = env
    rid = jit.request("alice", "soc-admins", 10, REASON)
    jit.approve(rid, "bob")
    clock.now += timedelta(minutes=11)
    kc.fail_remove = True
    with pytest.raises(RuntimeError):
        jit.reap()
    assert events(log)[-1]["outcome"] == "failure"
    assert jit.list("approved")                                    # still tracked, so the next run retries
    kc.fail_remove = False
    assert jit.reap() == 1


def test_drift_detects_and_remediates_out_of_band_admins(env):
    kc, jit, _, _ = env
    kc.add_user("breakglass", groups=["soc-admins"])
    kc.add_to_group("u-carol", "g1")                               # someone used the admin console directly
    rid = jit.request("alice", "soc-admins", 60, REASON)
    jit.approve(rid, "bob")
    found = jit.drift()
    assert [(f["user"], f["group"]) for f in found] == [("carol", "soc-admins")]
    jit.drift(remediate=True)
    assert ("u-carol", "g1") not in kc.membership and ("u-alice", "g1") in kc.membership
    assert ("u-breakglass", "g1") in kc.membership


def test_mfa_audit(env):
    kc, jit, _, _ = env
    kc.add_user("erin", mfa=False, required=["CONFIGURE_TOTP"])  # pending enrolment is fine
    kc.add_user("frank", mfa=False, enabled=False)                 # disabled is fine
    assert [f["user"] for f in jit.mfa_audit()] == ["dave"]
