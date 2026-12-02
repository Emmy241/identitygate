# IdentityGate: SSO, MFA and Just-in-Time Privileged Access

Identity controls for the [PerimeterWatch](https://github.com/Emmy241/perimeterwatch) lab:

- **Keycloak SSO with MFA everyone must use:** WebAuthn (security keys/passkeys) or TOTP, forced at
  first login and required on every new session. Password policy, brute-force lockout, and
  password-only token grants switched off.
- **Role-based access** through groups and roles, enforced in front of apps by oauth2-proxy and nginx.
- **Just-in-time privileged access (`igate`):** admin roles have no standing members. Access is
  requested with a reason, approved by a *different* person, time-boxed, and removed automatically
  along with the user's sessions.
- **Continuous assurance:** drift detection for admin rights granted outside JIT, and coverage checks
  for accounts without MFA.
- **Privileged SSH through Teleport**, with per-session MFA, session recording and time-limited root requests.
- **Detection:** 15 Wazuh rules over Keycloak events and the JIT audit log.
- **Mapped to SOC 2 and CIS Controls v8**, with evidence: [docs/controls.md](docs/controls.md).

![ci](https://github.com/Emmy241/identitygate/actions/workflows/ci.yml/badge.svg)

```mermaid
flowchart LR
  U[Operator<br/>pw-win / WireGuard] -->|HTTPS| N[nginx<br/>TLS, admin paths restricted]
  N --> O[oauth2-proxy<br/>group-based authz]
  O --> P[Ops portal<br/>/admin needs JIT grant]
  N --> K[Keycloak 26<br/>MFA flow, lockout,<br/>password policy]
  O -. OIDC .-> K
  C[igate CLI<br/>device login + MFA] --> J[JIT engine<br/>4-eyes, max duration,<br/>expiry + session kill]
  J -->|admin API, least privilege| K
  J --> A[(audit.jsonl)]
  K --> L[(keycloak.log<br/>user + admin events)]
  A --> W[Wazuh<br/>IG-001..IG-027]
  L --> W
  T[Teleport<br/>per-session MFA,<br/>recorded SSH, JIT root] --> S[Lab servers]
```

## Verified behaviour

The claims above are tested against a **running Keycloak 26**, not just unit-tested. CI starts
Keycloak, builds the realm and runs the live suite on every push.

| Claim | Test |
|---|---|
| Weak passwords are rejected | `test_password_policy_rejects_weak_passwords` |
| A password alone never completes login, and first login forces MFA enrolment | `test_new_users_must_enrol_mfa_and_cannot_skip_it` |
| Every new session needs the second factor, and wrong codes are rejected | `test_second_factor_required_on_every_new_session` |
| The OAuth password grant can't be used to skip MFA | `test_password_grant_cannot_bypass_mfa` |
| Repeated failures lock the account | `test_brute_force_lockout` |
| JIT grant adds the group, and expiry removes it and kills sessions | `test_jit_grant_expiry_and_session_revocation` |
| Admin-console privilege changes are detected and removed | `test_drift_catches_admin_console_changes` |
| A removed MFA factor is detected | `test_mfa_audit_flags_accounts_whose_factor_was_removed` |
| Operator identity comes from an MFA-backed session, and a forged token is refused | `test_device_login_identifies_the_operator` |
| The portal's admin area opens only during a grant (nginx + oauth2-proxy + Keycloak) | `test_admin_area_needs_live_jit_grant` |
| Wazuh rules fire correctly on real Keycloak log lines and JIT audit events | `tests/wazuh` |

## Quick start

```bash
# Keycloak + portal stack (see docs/deployment.md for DNS, firewall and certificates)
cd deploy && cp .env.example .env && ./gen-certs.sh && docker compose up -d
KC_URL=https://id.lab.internal KC_CA_BUNDLE=certs/lab-ca.crt KC_ADMIN_PASSWORD=... \
  ../keycloak/bootstrap.py --secrets-file .secrets.env

# JIT
pip install . && igate login
igate request soc-admins 60 "CHG-1042 rotate indexer certificates"
igate approve <id>          # as a different person in jit-approvers
```

## Repo layout

| Path | Contents |
|---|---|
| `keycloak/` | Realm as code (`realm-lab.json`) and an idempotent bootstrap that builds the MFA flow |
| `src/igate/` | JIT engine, Keycloak admin and device-login clients, CLI |
| `deploy/` | Docker Compose (Keycloak, Postgres, oauth2-proxy, Redis, nginx), TLS script, portal |
| `teleport/` | Teleport config and roles for MFA-per-session, recorded, just-in-time root |
| `wazuh/` | Keycloak decoder, 15 detection rules, agent config, deploy script |
| `systemd/` | Expiry every minute, drift and MFA checks every 15 minutes |
| `docs/` | Deployment, JIT runbook, Teleport, SOC 2 / CIS control mapping |
| `tests/` | `unit/` (policy engine), `wazuh/` (rules), `integration/` (live Keycloak + end-to-end portal) |

## Running the live tests yourself

```bash
docker run -d -p 8080:8080 -e KC_BOOTSTRAP_ADMIN_USERNAME=admin -e KC_BOOTSTRAP_ADMIN_PASSWORD=Admin-Pass-123 \
  quay.io/keycloak/keycloak:26.0.7 start-dev
export KC_URL=http://localhost:8080 KC_ADMIN_PASSWORD=Admin-Pass-123
python keycloak/bootstrap.py --secrets-file /tmp/kc.env && set -a && . /tmp/kc.env && set +a
pip install -e '.[dev]' && pytest tests/unit tests/wazuh tests/integration
```

## Limitations

Stated in [docs/controls.md](docs/controls.md#known-limitations-stated-not-hidden): Keycloak's conditional
second-factor flow means removing someone's MFA leaves them password-only until they re-enrol (covered
by detective controls). The JIT service account's role is broader than group management. Teleport
Community Edition can't use Keycloak SSO.

## License

MIT
