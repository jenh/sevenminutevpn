#!/bin/bash
set -euo pipefail

# Manage per-client ECDSA certificates and tls-crypt-v2 keys for SevenMinuteVPN.
# Usage:
#   sudo sevenminutevpn-client add <client-name> [output-dir] [owner-user]
#   sudo sevenminutevpn-client revoke <client-name>
#   sudo sevenminutevpn-client list

if [ "$EUID" -ne 0 ]; then
  echo "ERROR: Must be run as root (e.g. sudo sevenminutevpn-client ...)." >&2
  exit 1
fi

SCRIPT_DIR="$(cd "$(dirname "$(readlink -f "${BASH_SOURCE[0]}")")" && pwd)"
EASYRSA_DIR="/etc/openvpn/easy-rsa"
PKI_DIR="${EASYRSA_DIR}/pki"
SERVER_DIR="/etc/openvpn/server"
OPENVPN_BIN="/usr/local/sbin/openvpn"

usage() {
  cat <<EOF
Usage:
  sudo $(basename "$0") add <client-name> [output-dir] [owner-user]
  sudo $(basename "$0") revoke <client-name>
  sudo $(basename "$0") list
EOF
  exit 1
}

validate_client_name() {
  local name="$1"
  if [[ ! "$name" =~ ^[a-zA-Z0-9._-]+$ ]] || [ "$name" = "server" ] || [ "$name" = "ca" ]; then
    echo "ERROR: Invalid client name '$name'. Use [a-zA-Z0-9._-], and not 'server' or 'ca'." >&2
    exit 1
  fi
}

default_target_user() {
  if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && id "$SUDO_USER" >/dev/null 2>&1; then
    echo "$SUDO_USER"
  elif id ec2-user >/dev/null 2>&1; then
    echo "ec2-user"
  else
    echo "root"
  fi
}

cmd="${1:-}"
case "$cmd" in
  add)
    client="${2:-}"
    [ -n "$client" ] || usage
    validate_client_name "$client"

    owner="${4:-$(default_target_user)}"
    owner_home="$(getent passwd "$owner" | cut -d: -f6)"
    out_dir="${3:-${owner_home}/vpn-clients}"

    if [ ! -r "${SERVER_DIR}/.public_ip" ]; then
      echo "ERROR: Missing ${SERVER_DIR}/.public_ip. Run build-vpn.sh first." >&2
      exit 1
    fi
    myip="$(cat "${SERVER_DIR}/.public_ip")"

    export EASYRSA="$EASYRSA_DIR"
    export EASYRSA_PKI="$PKI_DIR"
    export EASYRSA_VARS_FILE="${EASYRSA_DIR}/vars"

    if [ -f "${PKI_DIR}/issued/${client}.crt" ]; then
      echo "ERROR: Client '${client}' already exists. Revoke it first or pick another name." >&2
      exit 1
    fi

    "${EASYRSA_DIR}/easyrsa" --batch build-client-full "$client" nopass
    mkdir -p "${PKI_DIR}/tls-crypt-v2"
    chmod 700 "${PKI_DIR}/tls-crypt-v2"
    "$OPENVPN_BIN" \
      --tls-crypt-v2 "${SERVER_DIR}/tls-crypt-v2.key" \
      --genkey tls-crypt-v2-client "${PKI_DIR}/tls-crypt-v2/${client}.key"
    chmod 600 "${PKI_DIR}/tls-crypt-v2/${client}.key"

    mkdir -p "$out_dir"
    chown "${owner}:${owner}" "$out_dir"
    chmod 700 "$out_dir"

    out_file="${out_dir}/${client}-${myip}.ovpn"
    python3 "${SCRIPT_DIR}/mkcliconf/mkcliconf.py" \
      --client "$client" \
      --remote "$myip" \
      --config "${SERVER_DIR}/server.conf" \
      --keystore "$PKI_DIR" \
      --output "$out_file"

    chown "${owner}:${owner}" "$out_file"
    chmod 600 "$out_file"
    echo "Client '${client}' profile ready at: ${out_file}"
    ;;

  revoke)
    client="${2:-}"
    [ -n "$client" ] || usage
    validate_client_name "$client"

    export EASYRSA="$EASYRSA_DIR"
    export EASYRSA_PKI="$PKI_DIR"
    export EASYRSA_VARS_FILE="${EASYRSA_DIR}/vars"

    "${EASYRSA_DIR}/easyrsa" --batch revoke "$client"
    "${EASYRSA_DIR}/easyrsa" --batch gen-crl

    cp "${PKI_DIR}/crl.pem" "${SERVER_DIR}/crl.pem"
    chown root:openvpn "${SERVER_DIR}/crl.pem"
    chmod 640 "${SERVER_DIR}/crl.pem"

    rm -f "${PKI_DIR}/tls-crypt-v2/${client}.key"
    rm -f /home/*/vpn-clients/"${client}"-*.ovpn /root/vpn-clients/"${client}"-*.ovpn 2>/dev/null || true

    systemctl restart openvpn-server@server
    echo "Client '${client}' revoked, CRL updated, and OpenVPN restarted to drop live sessions."
    ;;

  list)
    if [ ! -f "${PKI_DIR}/index.txt" ]; then
      echo "No PKI index found at ${PKI_DIR}/index.txt"
      exit 1
    fi
    printf "%-8s %-20s %s\n" "STATUS" "CERT_CN" "EXPIRES"
    awk -F'\t' '{
      status = ($1 == "V") ? "VALID" : (($1 == "R") ? "REVOKED" : $1);
      cn = $6; sub(/^.*\/CN=/, "", cn);
      printf "%-8s %-20s %s\n", status, cn, $2
    }' "${PKI_DIR}/index.txt"
    ;;

  *)
    usage
    ;;
esac
