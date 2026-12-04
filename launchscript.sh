#!/bin/bash
set -euo pipefail

# Paste this into the Launch Script (user-data) box on Amazon Lightsail or EC2
# using an Amazon Linux 2023 instance to automatically deploy a hardened,
# post-quantum OpenVPN 2.7 server.
#
# Optional overrides (set before running or inside user-data):
#   VPN_REPO    - Git repository URL (default: https://github.com/jenh/sevenminutevpn.git)
#   VPN_BRANCH  - Git branch/tag to clone (default: repository default branch, e.g. main)

REPO_URL="${VPN_REPO:-https://github.com/jenh/sevenminutevpn.git}"
BRANCH="${VPN_BRANCH:-}"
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

# Low-memory instances (e.g. 512 MB Lightsail) only have in-RAM zram and will OOM-kill dnf/gcc
mem_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo)"
if [ "$mem_kb" -lt 1572864 ] && ! grep -q '^/swapfile ' /proc/swaps; then
  echo "Low-RAM host (${mem_kb} kB); creating 1.5 GB swapfile..."
  rm -f /swapfile
  dd if=/dev/zero of=/swapfile bs=1M count=1536 status=none
  chmod 600 /swapfile
  mkswap /swapfile
  swapon /swapfile
  grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
fi

dnf install -y --setopt=install_weak_deps=False git
dnf clean all

rm -rf "$INSTALL_DIR"
if [ -n "$BRANCH" ]; then
  git clone --depth 1 --branch "$BRANCH" "$REPO_URL" "$INSTALL_DIR"
else
  git clone --depth 1 "$REPO_URL" "$INSTALL_DIR"
fi
echo "Checked out commit: $(git -C "$INSTALL_DIR" rev-parse HEAD)"
chmod 755 "$INSTALL_DIR"/*.sh "$INSTALL_DIR"/mkcliconf/*.py

cd "$INSTALL_DIR"
./build-vpn.sh
