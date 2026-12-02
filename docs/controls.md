# Control mapping: SOC 2 and CIS Controls v8

How IdentityGate implements each control, and where the evidence is. "Test" means an automated test in
this repo checks the behaviour against a running Keycloak (see `tests/integration`).

| Control | Requirement (summary) | IdentityGate implementation | Evidence |
|---|---|---|---|
| **CIS 6.3 / 6.4 / 6.5** · SOC 2 **CC6.1** | MFA for external apps, remote access and administrative access | Every browser login needs a second factor (WebAuthn or TOTP). First login forces TOTP enrolment. Password-only token grants are disabled. Teleport requires MFA per SSH session | Tests: `test_new_users_must_enrol_mfa…`, `test_second_factor_required_on_every_new_session`, `test_password_grant_cannot_bypass_mfa` · `teleport/teleport.yaml` |
| **CIS 5.2** · SOC 2 **CC6.1** | Unique, strong passwords | Policy: 14+ characters, mixed case and digits, not the username or email, last 5 not reused | Test: `test_password_policy_rejects_weak_passwords` · `keycloak/realm-lab.json` |
| SOC 2 **CC6.1** · CIS **6.x** | Protect credentials against guessing | Brute-force lockout (5 failures, increasing wait up to 15 min, quick-login detection) plus Wazuh alerts IG-003/IG-004 | Test: `test_brute_force_lockout` · `wazuh/identitygate_rules.xml` |
| **CIS 6.1** · SOC 2 **CC6.2** | Documented access-granting process | Accounts are created by an admin with a temporary password; access comes from group membership. Privileged access only via a JIT request with a reason, approved by a second person | `keycloak/bootstrap.py --create-user` · `docs/jit-runbook.md` · audit `jit.request` / `jit.grant` |
| **CIS 6.2** · SOC 2 **CC6.3** | Timely removal of access | JIT grants expire automatically (checked every minute). Removal also ends all sessions, and the portal re-checks within 5 minutes. A failed removal raises a level-12 alert and is retried | Tests: `test_jit_grant_expiry_and_session_revocation`, `test_admin_area_needs_live_jit_grant`, `test_failed_removal_is_loud_and_retried` |
| **CIS 5.4 / 6.8** · SOC 2 **CC6.3** | Least privilege, role-based access | Groups map to roles (analyst, ops, auditor, admin). Admin roles sit only in JIT-managed groups, with no standing members apart from sealed break-glass accounts. The JIT service account holds only `manage-users`, `view-users` and `query-groups` | Tests: `test_groups_and_roles`, `test_drift_catches_admin_console_changes` · `config/igate.yaml.example` |
| SOC 2 **CC6.3** (segregation of duties) | No self-approval of privilege | Four-eyes rule: the requester can't approve. Approvers must be in `jit-approvers`. Operator identity comes from an MFA-backed Keycloak session (device login), never from a command-line argument | Tests: `test_self_approval_blocked_and_audited`, `test_device_login_identifies_the_operator` |
| **CIS 6.7** | Centralised access control | Keycloak is the single identity provider for the lab portal (via oauth2-proxy) and the JIT tool. Wazuh SSO is a documented next step | `deploy/compose.yaml`, `deploy/nginx.conf` |
| **CIS 8.2 / 8.5** · SOC 2 **CC7.2** | Collect detailed audit logs | Keycloak user and admin events (logins, failures, credential and group changes) plus the JIT audit log go to Wazuh. Teleport records every SSH session | `wazuh/agent-localfile.xml` · Teleport `session_recording: node` |
| **CIS 8.11** · SOC 2 **CC7.2 / CC7.3** | Review logs, detect anomalies | 15 Wazuh rules: brute force, locked-account use, MFA removal by an admin, group changes outside JIT, self-approval attempts, privilege drift, failed revocations, accounts with no MFA | `wazuh/identitygate_rules.xml` · `tests/wazuh` (rules tested on real Keycloak log lines) |
| SOC 2 **CC6.1** (continuous assurance) | Controls keep operating between audits | Every 15 minutes, `igate drift` and `igate mfa-audit` check design against reality: privileged members without a grant, and enabled users without a second factor | `systemd/igate-assurance.*` · test `test_mfa_audit_flags_accounts_whose_factor_was_removed` |

## Known limitations (stated, not hidden)

- **Removing a user's MFA credential lets them sign in with a password only**, until they enrol again.
  This is how Keycloak's conditional second-factor flow works. It's compensated by detective controls:
  IG-006 fires when an admin removes a credential, and `igate mfa-audit` flags the account within 15 minutes.
- The JIT service account's `manage-users` role could also reset passwords. Fine-grained admin
  permissions (Keycloak v2 FGAP) can narrow it to group membership only. That's a documented next step.
- Teleport Community Edition uses its own local users. SSO from Keycloak into Teleport needs Teleport Enterprise.
