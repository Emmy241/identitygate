# Teleport: privileged SSH with per-session MFA and recording

Keycloak and the JIT service govern *application* privilege. Teleport governs *shell* access to the lab
servers: nobody has standing root, every session needs a fresh MFA touch, and every session is recorded.

## Install on pw-secops

```bash
curl https://cdn.teleport.dev/install.sh | bash -s <current-major-version>   # see goteleport.com/docs for the version
sudo cp teleport/teleport.yaml /etc/teleport.yaml
sudo cp deploy/certs/lab.crt deploy/certs/lab.key /etc/teleport/
sudo systemctl enable --now teleport
sudo tctl create -f teleport/roles.yaml
sudo tctl users add emmanuel --roles=lab-ops,lab-approver --logins=ops
sudo useradd -m ops                                         # the unprivileged login on the node
```

Open the invite link, set a password and register WebAuthn or TOTP.

## Just-in-time root

```bash
tsh login --proxy=teleport.lab.internal:3080 --user=emmanuel
tsh request create --roles=lab-root --reason="CHG-1042 rotate certs" --max-duration=1h
# Community Edition: an admin approves on the auth server
sudo tctl requests ls
sudo tctl requests approve <request-id> --reason="matches CHG-1042"
tsh login --request-id=<request-id>
tsh ssh root@pw-secops        # prompts for MFA again (require_session_mfa)
```

## Evidence

- **Session recordings:** *Web UI → Audit → Session Recordings* (replayable), or `tsh play <session-id>`.
- **Audit log:** `/var/lib/teleport/log/*.log` (JSON). Add it to the Wazuh agent as a `json` localfile.

## Edition notes

Community Edition covers per-session MFA, session recording and role requests approved with `tctl`.
Peer review with approval thresholds, and OIDC SSO from Keycloak, need Teleport Enterprise.
