# Deployment (PerimeterWatch lab, pw-secops)

Runs alongside Wazuh on `pw-secops` (10.10.20.10). Extra RAM: about 1.3 GB (Keycloak 768 MB, the
rest small). On a 16 GB host, give pw-secops 7 GB during this stage.

## 1. DNS and firewall (pfSense)

- **Services → DNS Resolver → Host Overrides:** `id.lab.internal`, `portal.lab.internal` and
  `teleport.lab.internal` → `10.10.20.10`.
- **Firewall → Rules → LAN:** pass TCP from LAN net to `SECOPS_SERVER` on 443 (SSO and portal) and 3080 (Teleport).
- **WG:** add 443 and 3080 to `ADMIN_PORTS` so you can administer them from your host.

## 2. Keycloak, portal and proxy

```bash
git clone https://github.com/Emmy241/identitygate.git /opt/identitygate && cd /opt/identitygate/deploy
cp .env.example .env && nano .env          # long random passwords
./gen-certs.sh                             # lab CA + cert; trust certs/lab-ca.crt on pw-win and your host
docker compose up -d postgres keycloak nginx
pip install requests && cd ..
KC_URL=https://id.lab.internal KC_CA_BUNDLE=deploy/certs/lab-ca.crt KC_ADMIN_PASSWORD='<from .env>' \
  ./keycloak/bootstrap.py --secrets-file deploy/.secrets.env
cd deploy && docker compose up -d          # starts oauth2-proxy, redis and the portal with the secrets
```

Create people with a temporary password. Each must change it and enrol MFA at first login:

```bash
./keycloak/bootstrap.py --create-user emmanuel --groups soc-analysts,jit-approvers
./keycloak/bootstrap.py --create-user analyst1 --groups soc-analysts
./keycloak/bootstrap.py --create-user breakglass-admin --groups soc-admins   # seal the password offline
```

Then sign in at `https://portal.lab.internal` from pw-win, enrol TOTP, and register a security key or
passkey under *Account → Signing in*.

**Lock down the master realm:** create a personal admin in `master` with MFA, then disable the bootstrap
`admin` user. nginx already limits `/admin` and `/realms/master` to the SecOps and WireGuard networks.

## 3. JIT service

```bash
sudo useradd -r -s /usr/sbin/nologin igate
sudo python3 -m venv /opt/identitygate/.venv && sudo /opt/identitygate/.venv/bin/pip install /opt/identitygate
sudo install -d -o igate -m 750 /etc/identitygate /var/lib/identitygate /var/log/identitygate
sudo cp config/igate.yaml.example /etc/identitygate/igate.yaml
sudo cp deploy/certs/lab-ca.crt /etc/identitygate/
grep JIT_CLIENT_SECRET deploy/.secrets.env | sudo tee /etc/identitygate/igate.env >/dev/null
sudo chmod 600 /etc/identitygate/igate.env && sudo chown igate /etc/identitygate/igate.env
sudo cp systemd/igate-*.{service,timer} /etc/systemd/system/
sudo systemctl daemon-reload && sudo systemctl enable --now igate-reap.timer igate-assurance.timer
```

Operators run `igate` from pw-secops with `IGATE_CONFIG=/etc/identitygate/igate.yaml`. `igate login`
opens a device login: sign in with MFA in any browser, and the CLI uses that identity.

## 4. Wazuh

```bash
cat wazuh/agent-localfile.xml     # add these blocks to the Wazuh agent on pw-secops, restart the agent
KC_URL=https://id.lab.internal KC_CA_BUNDLE=deploy/certs/lab-ca.crt KC_ADMIN_PASSWORD=... ./wazuh/deploy.sh
```

Check: a wrong password at the portal produces IG-002 in Wazuh within a minute.

## 5. Teleport (privileged SSH)

See [teleport.md](teleport.md).
