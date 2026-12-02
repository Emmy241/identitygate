"""igate - just-in-time privileged access for the PerimeterWatch lab.

Operators sign in through Keycloak (device login, password + MFA); the CLI never takes a username
on trust.

  igate login
  igate request soc-admins 60 "CHG-1042 rotate Wazuh indexer certs"
  igate list --status pending
  igate approve 3f9a2c1d --note "matches CHG-1042"
  igate deny 3f9a2c1d --note "use the runbook instead"
  igate revoke 3f9a2c1d

Service commands (run by systemd on the SecOps server, no operator login):
  igate reap            remove expired grants and end sessions
  igate drift [--remediate]
  igate mfa-audit
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

import yaml

from .jit import JIT, Audit, JITError
from .keycloak import KCConfig, KeycloakAdmin, device_login, whoami

CONFIG = Path(os.environ.get("IGATE_CONFIG", "/etc/identitygate/igate.yaml"))


def load(path: Path) -> tuple[KCConfig, dict]:
    raw = yaml.safe_load(path.read_text())
    secret = os.environ.get("JIT_CLIENT_SECRET") or raw.get("keycloak", {}).get("service_client_secret", "")
    kc = raw["keycloak"]
    cfg = KCConfig(url=kc["url"].rstrip("/"), realm=kc.get("realm", "lab"), service_client_secret=secret,
                   verify=kc.get("ca_bundle", True))
    return cfg, raw


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="igate", description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--config", type=Path, default=CONFIG)
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("login")
    p = sub.add_parser("request"); p.add_argument("group"); p.add_argument("minutes", type=int); p.add_argument("reason")
    p = sub.add_parser("approve"); p.add_argument("id"); p.add_argument("--note", default="")
    p = sub.add_parser("deny"); p.add_argument("id"); p.add_argument("--note", required=True)
    p = sub.add_parser("revoke"); p.add_argument("id")
    p = sub.add_parser("list"); p.add_argument("--status")
    sub.add_parser("reap")
    p = sub.add_parser("drift"); p.add_argument("--remediate", action="store_true")
    sub.add_parser("mfa-audit")
    args = ap.parse_args(argv)

    cfg, raw = load(args.config)
    if args.cmd == "login":
        device_login(cfg)
        print(f"Signed in as {whoami(cfg)}")
        return 0
    jit = JIT(KeycloakAdmin(cfg), Path(raw.get("db", "/var/lib/identitygate/jit.db")),
              Audit(Path(raw.get("audit_log", "/var/log/identitygate/audit.jsonl"))),
              break_glass=set(raw.get("break_glass", [])))
    try:
        if args.cmd == "request":
            rid = jit.request(whoami(cfg), args.group, args.minutes, args.reason)
            print(f"Request {rid} pending approval by a member of jit-approvers")
        elif args.cmd == "approve":
            print(f"Granted until {jit.approve(args.id, whoami(cfg), args.note)} (UTC)")
        elif args.cmd == "deny":
            jit.deny(args.id, whoami(cfg), args.note)
            print("Denied")
        elif args.cmd == "revoke":
            jit.revoke(args.id, whoami(cfg))
            print("Revoked and sessions ended")
        elif args.cmd == "list":
            for r in jit.list(args.status):
                print(f"{r['id']}  {r['status']:<8} {r['requester']:<12} {r['grp']:<14} {r['minutes']:>4}m  "
                      f"{r['expires_at'] or '':<20}  {r['reason']}")
        elif args.cmd == "reap":
            print(f"Expired {jit.reap()} grant(s)")
        elif args.cmd == "drift":
            found = jit.drift(args.remediate)
            for f in found:
                print(f"DRIFT {f['user']} in {f['group']} ({f['outcome']})")
            return 1 if found and not args.remediate else 0
        elif args.cmd == "mfa-audit":
            found = jit.mfa_audit()
            for f in found:
                print(f"NO MFA: {f['user']}")
            return 1 if found else 0
    except (JITError, PermissionError) as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
