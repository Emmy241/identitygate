#!/usr/bin/env bash
# Load IdentityGate decoders/rules into the PerimeterWatch Wazuh manager container.
# Needs KC_URL, KC_ADMIN_PASSWORD (to look up the jit-service service-account user id).
set -euo pipefail
HERE="$(cd "$(dirname "$0")" && pwd)"
CONTAINER="$(docker ps --filter name=wazuh.manager --format '{{.Names}}' | head -n1)"
[[ -n "$CONTAINER" ]] || { echo "Wazuh manager container not running"; exit 1; }
SA_ID=$(python3 - <<'PY'
import os, requests
kc = os.environ["KC_URL"].rstrip("/")
verify = os.environ.get("KC_CA_BUNDLE", True)
t = requests.post(f"{kc}/realms/master/protocol/openid-connect/token", verify=verify, data={
    "grant_type": "password", "client_id": "admin-cli",
    "username": os.environ.get("KC_ADMIN_USER", "admin"), "password": os.environ["KC_ADMIN_PASSWORD"]}).json()["access_token"]
h = {"Authorization": f"Bearer {t}"}
c = requests.get(f"{kc}/admin/realms/lab/clients", params={"clientId": "jit-service"}, headers=h, verify=verify).json()[0]
print(requests.get(f"{kc}/admin/realms/lab/clients/{c['id']}/service-account-user", headers=h, verify=verify).json()["id"])
PY
)
tmp=$(mktemp)
sed "s/__JIT_SA_USER_ID__/${SA_ID}/" "$HERE/identitygate_rules.xml" > "$tmp"
docker cp "$HERE/identitygate_decoders.xml" "$CONTAINER:/var/ossec/etc/decoders/identitygate_decoders.xml"
docker cp "$tmp" "$CONTAINER:/var/ossec/etc/rules/identitygate_rules.xml"
rm -f "$tmp"
docker exec "$CONTAINER" chown wazuh:wazuh /var/ossec/etc/decoders/identitygate_decoders.xml /var/ossec/etc/rules/identitygate_rules.xml
docker exec "$CONTAINER" /var/ossec/bin/wazuh-analysisd -t
docker exec "$CONTAINER" /var/ossec/bin/wazuh-control restart
echo "IdentityGate rules loaded (JIT service account: $SA_ID)"
