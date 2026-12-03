#!/bin/bash
set -euo pipefail

# Paste this into the Launch Script (user-data) box on Amazon Lightsail or EC2
# using an Amazon Linux 2023 instance to automatically deploy a hardened,
# post-quantum OpenVPN 2.7 server.
#
# Optional overrides (set before running or inside user-data):
#   VPN_REPO    - Git repository URL (default: https://github.com/jenh/sevenminutevpn.git)
#   VPN_BRANCH  - Git branch/tag to clone (default: master)

REPO_URL="${VPN_REPO:-https://github.com/jenh/sevenminutevpn.git}"
BRANCH="${VPN_BRANCH:-master}"
INSTALL_DIR="/opt/sevenminutevpn"

if [ -r /etc/os-release ]; then
  # shellcheck disable=SC1091
  . /etc/os-release
else
  echo "ERROR: Cannot read /etc/os-release. Only Amazon Linux 2023 is supported." >&2
  exit 1
fi

if [ "${ID:-}" != "amzn" ] || [ "${VERSION_ID:-}" != "2023" ]; then
  echo "ERROR: Detected OS '${PRETTY_NAME:-unknown}'. Only Amazon Linux 2023 is supported." >&2
  exit 1
fi

dnf install -y git

rm -rf "$INSTALL_DIR"
git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
chmod 755 "$INSTALL_DIR"/*.sh "$INSTALL_DIR"/mkcliconf/*.py

cd "$INSTALL_DIR"
./build-vpn.sh
