#!/bin/bash
set -euo pipefail
exec > >(tee /var/log/beacon-tower-bootstrap.log) 2>&1

# Public IP from IMDSv2, so the API server certificate is valid for it.
TOKEN=$(curl -sS -X PUT http://169.254.169.254/latest/api/token -H 'X-aws-ec2-metadata-token-ttl-seconds: 60')
PUBLIC_IP=$(curl -sS -H "X-aws-ec2-metadata-token: $TOKEN" http://169.254.169.254/latest/meta-data/public-ipv4)

curl -sfL https://get.k3s.io | INSTALL_K3S_VERSION="${k3s_version}" \
  INSTALL_K3S_EXEC="server --tls-san $PUBLIC_IP --write-kubeconfig-mode 600" sh -

# Helm, so the chart in this repo can be installed on the node itself.
curl -sfL https://raw.githubusercontent.com/helm/helm/main/scripts/get-helm-3 | bash

echo "k3s ready"
