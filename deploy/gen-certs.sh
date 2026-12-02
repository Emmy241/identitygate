#!/usr/bin/env bash
# Lab CA and TLS certificates for the IdentityGate front door. Import certs/lab-ca.crt into the
# browsers/OS trust store of machines that use the portal (pw-win, your host over WireGuard).
set -euo pipefail
cd "$(dirname "$0")" && mkdir -p certs && cd certs
[[ -f lab-ca.key ]] || openssl req -x509 -newkey rsa:4096 -sha256 -days 825 -nodes \
  -keyout lab-ca.key -out lab-ca.crt -subj "/CN=PerimeterWatch Lab CA"
openssl req -newkey rsa:2048 -nodes -keyout lab.key -out lab.csr -subj "/CN=id.lab.internal"
openssl x509 -req -in lab.csr -CA lab-ca.crt -CAkey lab-ca.key -CAcreateserial -days 397 -sha256 -out lab.crt \
  -extfile <(printf "subjectAltName=DNS:id.lab.internal,DNS:portal.lab.internal,DNS:teleport.lab.internal\nextendedKeyUsage=serverAuth")
chmod 600 lab-ca.key lab.key && rm -f lab.csr
echo "Issued certs/lab.crt for id, portal and teleport .lab.internal (CA: certs/lab-ca.crt)"
