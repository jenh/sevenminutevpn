#!/bin/bash
set -euo pipefail

# Hardened Post-Quantum OpenVPN 2.7 installer for Amazon Linux 2023 (EC2 & Lightsail).
# - Compiles OpenVPN 2.7.10 from GPG-verified source against AL2023 OpenSSL 3.5+
# - Enforces TLS 1.3 + X25519MLKEM768 hybrid post-quantum key exchange
# - Uses tls-crypt-v2 (per-client wrapped keys) + ECDSA secp384r1 PKI + CRL
# - Configures nftables default-deny firewall + dynamic-interface NAT
# - Configures dnsmasq ad-blocking bound strictly to localhost and tun0
# - Outputs client .ovpn profiles to /home/<user>/vpn-clients (no web server)

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OPENVPN_FALLBACK_VERSION="2.7.10"
OPENVPN_VERSION="${OPENVPN_VERSION:-}"
OPENVPN_GPG_FPR="F554A3687412CFFEBDEFE0A312F5F7B42F2B01E7"
EASYRSA_TAG="${EASYRSA_TAG:-v3.2.7}"
UPSTREAM_DNS_1="${VPN_UPSTREAM_DNS_1:-1.1.1.1}"
UPSTREAM_DNS_2="${VPN_UPSTREAM_DNS_2:-9.9.9.9}"
INITIAL_CLIENT="${VPN_INITIAL_CLIENT:-client1}"
LOG="/var/log/sevenminutevpn-build.log"

umask 022

if [ "$EUID" -ne 0 ]; then
  echo "ERROR: Script must be run as root. Usage: sudo ./build-vpn.sh" >&2
  exit 1
fi

touch "$LOG"
chmod 600 "$LOG"
exec > >(tee -a "$LOG") 2>&1

echo "=== SevenMinuteVPN AL2023 Hardened Post-Quantum Setup ==="
echo "Logging to: $LOG"

# Determine unprivileged user for delivering .ovpn client profiles
if [ -n "${SUDO_USER:-}" ] && [ "$SUDO_USER" != "root" ] && id "$SUDO_USER" >/dev/null 2>&1; then
  TARGET_USER="$SUDO_USER"
elif id ec2-user >/dev/null 2>&1; then
  TARGET_USER="ec2-user"
else
  TARGET_USER="root"
fi

TARGET_HOME="$(getent passwd "$TARGET_USER" | cut -d: -f6)"
CLIENT_OUT_DIR="${TARGET_HOME}/vpn-clients"

validate_ipv4() {
  local ip="$1"
  if [[ ! "$ip" =~ ^([0-9]{1,3}\.){3}[0-9]{1,3}$ ]]; then
    return 1
  fi
  local IFS='.'
  read -r o1 o2 o3 o4 <<<"$ip"
  for o in "$o1" "$o2" "$o3" "$o4"; do
    if (( o < 0 || o > 255 )); then
      return 1
    fi
  done
  return 0
}

secure_curl() {
  local tls_flag="--tlsv1.3"
  if ! curl --version 2>/dev/null | grep -qi "OpenSSL"; then
    tls_flag="--tlsv1.2"
  fi
  curl -fsSL --proto '=https' "$tls_flag" "$@"
}

detect_public_ip() {
  local ip=""
  local token=""
  # Prefer IMDSv2 when running on EC2/Lightsail
  token="$(curl -fsS --connect-timeout 2 --max-time 4 -X PUT \
    -H "X-aws-ec2-metadata-token-ttl-seconds: 60" \
    "http://169.254.169.254/latest/api/token" 2>/dev/null || true)"
  if [ -n "$token" ]; then
    ip="$(curl -fsS --connect-timeout 2 --max-time 4 \
      -H "X-aws-ec2-metadata-token: ${token}" \
      "http://169.254.169.254/latest/meta-data/public-ipv4" 2>/dev/null || true)"
  fi
  if ! validate_ipv4 "${ip:-}"; then
    ip="$(secure_curl --connect-timeout 5 --max-time 10 \
      "https://checkip.amazonaws.com" 2>/dev/null | tr -d '[:space:]' || true)"
  fi
  if ! validate_ipv4 "${ip:-}"; then
    echo "ERROR: Could not determine a valid public IPv4 address (got '${ip:-empty}')." >&2
    exit 1
  fi
  echo "$ip"
}

check_os_and_openssl() {
  if [ ! -r /etc/os-release ]; then
    echo "ERROR: Cannot read /etc/os-release." >&2
    exit 1
  fi
  # shellcheck disable=SC1091
  . /etc/os-release
  if [ "${ID:-}" != "amzn" ] || [ "${VERSION_ID:-}" != "2023" ]; then
    echo "ERROR: Detected '${PRETTY_NAME:-unknown}'. Only Amazon Linux 2023 is supported." >&2
    exit 1
  fi

  # Ensure disk-backed swap exists on low-RAM hosts (zram alone isn't enough for dnf/gcc)
  local mem_kb
  mem_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo)"
  if [ "$mem_kb" -lt 1572864 ] && ! grep -q '^/swapfile ' /proc/swaps; then
    echo "--- Low-memory system (${mem_kb} kB RAM); creating 1.5 GB swapfile ---"
    rm -f /swapfile
    dd if=/dev/zero of=/swapfile bs=1M count=1536 status=none
    chmod 600 /swapfile
    mkswap /swapfile
    swapon /swapfile
    grep -q '^/swapfile ' /etc/fstab || echo '/swapfile none swap sw 0 0' >> /etc/fstab
  fi

  echo "--- Updating Amazon Linux 2023 packages ---"
  dnf upgrade -y
  dnf clean all

  echo "--- Installing build & runtime dependencies ---"
  dnf install -y --setopt=install_weak_deps=False \
    gcc make autoconf automake libtool pkgconfig \
    openssl-devel libnl3-devel libcap-ng-devel pam-devel systemd-devel \
    ca-certificates git python3 tar gzip xz nftables dnsmasq iproute

  # Avoid curl-minimal / gnupg2-minimal package conflicts on AL2023
  if ! command -v curl >/dev/null 2>&1; then
    dnf install -y --allowerasing --setopt=install_weak_deps=False curl
  fi
  if ! command -v gpg-agent >/dev/null 2>&1; then
    dnf install -y --allowerasing --setopt=install_weak_deps=False gnupg2
  fi
  dnf clean all

  local ssl_ver
  ssl_ver="$(openssl version | awk '{print $2}')"
  echo "Detected OpenSSL version: $ssl_ver"
  if ! awk -v v="$ssl_ver" 'BEGIN {
    split(v, a, ".");
    if (a[1] > 3 || (a[1] == 3 && a[2] >= 5)) exit 0;
    exit 1;
  }'; then
    echo "ERROR: OpenSSL >= 3.5 is required for native X25519MLKEM768 (found $ssl_ver)." >&2
    exit 1
  fi
}

resolve_openvpn_version() {
  if [ -n "$OPENVPN_VERSION" ]; then
    return 0
  fi
  local latest=""
  latest="$(secure_curl --connect-timeout 5 --max-time 10 \
    "https://api.github.com/repos/OpenVPN/openvpn/releases/latest" 2>/dev/null \
    | python3 -c "import json,sys; print(json.load(sys.stdin).get('tag_name','').lstrip('v'))" 2>/dev/null || true)"
  if [[ "$latest" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    OPENVPN_VERSION="$latest"
  else
    echo "WARNING: Could not query latest OpenVPN release; falling back to ${OPENVPN_FALLBACK_VERSION}." >&2
    OPENVPN_VERSION="$OPENVPN_FALLBACK_VERSION"
  fi
}

install_openvpn() {
  resolve_openvpn_version
  if [ "${FORCE_REBUILD:-0}" != "1" ] && \
     /usr/local/sbin/openvpn --version 2>/dev/null | grep -q "^OpenVPN ${OPENVPN_VERSION} "; then
    echo "--- OpenVPN ${OPENVPN_VERSION} already installed; skipping rebuild ---"
  else
    echo "--- Downloading and verifying OpenVPN ${OPENVPN_VERSION} ---"
    local build_dir
    build_dir="$(mktemp -d /tmp/openvpn-build.XXXXXX)"
    local gnupg_home="${build_dir}/gnupg"
    mkdir -p "$gnupg_home"
    chmod 700 "$gnupg_home"

    local sw_url="https://swupdate.openvpn.org/community/releases"
    local gh_url="https://github.com/OpenVPN/openvpn/releases/download/v${OPENVPN_VERSION}"
    local tarball="${build_dir}/openvpn-${OPENVPN_VERSION}.tar.gz"
    local sigfile="${build_dir}/openvpn-${OPENVPN_VERSION}.tar.gz.asc"
    local keyfile="${build_dir}/openvpn-release.asc"

    if ! secure_curl "${sw_url}/openvpn-${OPENVPN_VERSION}.tar.gz" -o "$tarball"; then
      secure_curl "${gh_url}/openvpn-${OPENVPN_VERSION}.tar.gz" -o "$tarball"
    fi
    if ! secure_curl "${sw_url}/openvpn-${OPENVPN_VERSION}.tar.gz.asc" -o "$sigfile"; then
      secure_curl "${gh_url}/openvpn-${OPENVPN_VERSION}.tar.gz.asc" -o "$sigfile"
    fi

    # Fetch OpenVPN Security Mailing List signing key over HTTPS
    if ! secure_curl \
      "https://keys.openpgp.org/vks/v1/by-fingerprint/${OPENVPN_GPG_FPR}" -o "$keyfile"; then
      secure_curl \
        "https://keyserver.ubuntu.com/pks/lookup?op=get&options=mr&search=0x${OPENVPN_GPG_FPR}" -o "$keyfile"
    fi

    GNUPGHOME="$gnupg_home" gpg --batch --import "$keyfile"

    local imported_fpr
    imported_fpr="$(GNUPGHOME="$gnupg_home" gpg --batch --with-colons --fingerprint "$OPENVPN_GPG_FPR" \
      | awk -F: '/^fpr:/ && !found {print $10; found=1}')"
    if [ "$imported_fpr" != "$OPENVPN_GPG_FPR" ]; then
      echo "ERROR: GPG key fingerprint mismatch! Expected $OPENVPN_GPG_FPR, got ${imported_fpr:-none}." >&2
      rm -rf "$build_dir"
      exit 1
    fi

    GNUPGHOME="$gnupg_home" gpg --batch --verify "$sigfile" "$tarball"
    echo "GPG signature verified for openvpn-${OPENVPN_VERSION}.tar.gz"

    tar -xzf "$tarball" -C "$build_dir"
    pushd "${build_dir}/openvpn-${OPENVPN_VERSION}" >/dev/null

    CFLAGS="-O2 -pipe -fPIE -fstack-protector-strong -D_FORTIFY_SOURCE=2" \
    LDFLAGS="-pie -Wl,-z,relro,-z,now" \
    ./configure \
      --prefix=/usr/local \
      --sysconfdir=/etc/openvpn \
      --enable-systemd \
      --enable-dco \
      --disable-lzo \
      --disable-lz4

    local mem_kb jobs
    mem_kb="$(awk '/MemTotal:/ {print $2}' /proc/meminfo)"
    if [ "$mem_kb" -lt 1572864 ]; then
      jobs=1
    else
      jobs="$(nproc)"
    fi

    make -j"$jobs"
    make install
    popd >/dev/null
    rm -rf "$build_dir"

    /usr/local/sbin/openvpn --version
  fi

  # Ensure unprivileged openvpn service account exists
  if ! id openvpn >/dev/null 2>&1; then
    useradd --system --no-create-home --shell /sbin/nologin openvpn
  fi

  # Ensure systemd sees openvpn-server@.service as a regular unit file (symlinks fail systemctl enable)
  local unit_src=""
  for candidate in \
    /usr/local/lib/systemd/system/openvpn-server@.service \
    /usr/local/lib64/systemd/system/openvpn-server@.service; do
    if [ -f "$candidate" ]; then
      unit_src="$candidate"
      break
    fi
  done

  # Remove any symlinked unit left by earlier runs (systemd refuses to enable symlinked units)
  if [ -L /etc/systemd/system/openvpn-server@.service ]; then
    rm -f /etc/systemd/system/openvpn-server@.service
  fi

  if [ ! -f /usr/lib/systemd/system/openvpn-server@.service ] && [ -n "$unit_src" ]; then
    cp -f "$unit_src" /etc/systemd/system/openvpn-server@.service
    chmod 644 /etc/systemd/system/openvpn-server@.service
  fi

  # Remove upstream --status CLI arg so disabling 'status' in server.conf works without /run permission errors
  mkdir -p /etc/systemd/system/openvpn-server@.service.d
  cat > /etc/systemd/system/openvpn-server@.service.d/no-status.conf <<'EOF'
[Service]
ExecStart=
ExecStart=/usr/local/sbin/openvpn --suppress-timestamps --config %i.conf
EOF
  chmod 644 /etc/systemd/system/openvpn-server@.service.d/no-status.conf
  systemctl daemon-reload
}

setup_pki_and_server() {
  local myip="$1"
  echo "--- Setting up Easy-RSA ${EASYRSA_TAG} (ECDSA secp384r1) & tls-crypt-v2 ---"

  local tmp_er
  tmp_er="$(mktemp -d /tmp/easyrsa-src.XXXXXX)"
  git clone --depth 1 --branch "$EASYRSA_TAG" "https://github.com/OpenVPN/easy-rsa.git" "$tmp_er/easy-rsa"

  rm -rf /etc/openvpn/easy-rsa
  mkdir -p /etc/openvpn/easy-rsa /etc/openvpn/server /var/log/openvpn
  cp -r "$tmp_er/easy-rsa/easyrsa3/." /etc/openvpn/easy-rsa/
  rm -rf "$tmp_er"

  chmod 700 /etc/openvpn/easy-rsa

  cat > /etc/openvpn/easy-rsa/vars <<EOF
set_var EASYRSA          "/etc/openvpn/easy-rsa"
set_var EASYRSA_PKI      "/etc/openvpn/easy-rsa/pki"
set_var EASYRSA_ALGO     "ec"
set_var EASYRSA_CURVE    "secp384r1"
set_var EASYRSA_DIGEST   "sha384"
set_var EASYRSA_CA_EXPIRE 3650
# Server & client cert lifetime (days). Bump (e.g. 1825) if you don't plan to rebuild annually.
set_var EASYRSA_CERT_EXPIRE 365
set_var EASYRSA_CRL_DAYS 3650
set_var EASYRSA_BATCH    "1"
EOF
  chmod 600 /etc/openvpn/easy-rsa/vars

  export EASYRSA="/etc/openvpn/easy-rsa"
  export EASYRSA_PKI="/etc/openvpn/easy-rsa/pki"
  export EASYRSA_VARS_FILE="/etc/openvpn/easy-rsa/vars"

  /etc/openvpn/easy-rsa/easyrsa --batch init-pki
  /etc/openvpn/easy-rsa/easyrsa --batch --req-cn="SevenMinuteVPN-CA" build-ca nopass
  /etc/openvpn/easy-rsa/easyrsa --batch --subject-alt-name="IP:${myip}" build-server-full server nopass
  /etc/openvpn/easy-rsa/easyrsa --batch gen-crl

  mkdir -p /etc/openvpn/easy-rsa/pki/tls-crypt-v2
  chmod 700 /etc/openvpn/easy-rsa/pki/tls-crypt-v2
  /usr/local/sbin/openvpn --genkey tls-crypt-v2-server /etc/openvpn/server/tls-crypt-v2.key

  # Copy only needed runtime artifacts into /etc/openvpn/server (CA key stays isolated)
  cp /etc/openvpn/easy-rsa/pki/ca.crt /etc/openvpn/server/ca.crt
  cp /etc/openvpn/easy-rsa/pki/issued/server.crt /etc/openvpn/server/server.crt
  cp /etc/openvpn/easy-rsa/pki/private/server.key /etc/openvpn/server/server.key
  cp /etc/openvpn/easy-rsa/pki/crl.pem /etc/openvpn/server/crl.pem

  chown root:openvpn /etc/openvpn/server
  chmod 750 /etc/openvpn/server
  chown root:openvpn /etc/openvpn/server/ca.crt /etc/openvpn/server/server.crt /etc/openvpn/server/crl.pem
  chmod 640 /etc/openvpn/server/ca.crt /etc/openvpn/server/server.crt /etc/openvpn/server/crl.pem
  chown root:root /etc/openvpn/server/server.key /etc/openvpn/server/tls-crypt-v2.key
  chmod 600 /etc/openvpn/server/server.key /etc/openvpn/server/tls-crypt-v2.key

  chown openvpn:openvpn /var/log/openvpn
  chmod 750 /var/log/openvpn

  # Note: status + verb 3 log connection metadata/CIPHER lines for initial verification.
  # Once tested, switch to 'verb 0' and remove 'status' in server.conf for minimal logging.
  cat > /etc/openvpn/server/server.conf <<EOF
port 1194
proto udp
dev tun
topology subnet

ca /etc/openvpn/server/ca.crt
cert /etc/openvpn/server/server.crt
key /etc/openvpn/server/server.key
dh none
crl-verify /etc/openvpn/server/crl.pem

tls-crypt-v2 /etc/openvpn/server/tls-crypt-v2.key
tls-version-min 1.3
tls-ciphersuites TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256
tls-groups X25519MLKEM768
remote-cert-tls client

data-ciphers AES-256-GCM:CHACHA20-POLY1305
allow-compression no
# Clamp TCP MSS so TLS/HTTPS handshakes don't stall on lower-MTU paths (e.g. T-Mobile 464XLAT, cellular, PPPoE)
mssfix 1280

server 10.8.0.0 255.255.255.0
duplicate-cn

push "redirect-gateway def1 bypass-dhcp"
push "dhcp-option DNS 10.8.0.1"

keepalive 10 120
explicit-exit-notify 1
persist-tun

user openvpn
group openvpn

status /var/log/openvpn/openvpn-status.log 30
verb 3
EOF
  chmod 640 /etc/openvpn/server/server.conf
  chown root:openvpn /etc/openvpn/server/server.conf
}

setup_networking_and_firewall() {
  echo "--- Configuring sysctl and nftables firewall ---"
  local primary_iface
  primary_iface="$(ip -4 route show default | awk '/default/ && !found {print $5; found=1}')"
  if [ -z "$primary_iface" ] || [[ ! "$primary_iface" =~ ^[a-zA-Z0-9._-]+$ ]]; then
    echo "ERROR: Could not detect valid default network interface (got '${primary_iface:-empty}')." >&2
    exit 1
  fi
  echo "Detected primary network interface: $primary_iface"

  cat > /etc/sysctl.d/99-sevenminutevpn.conf <<EOF
net.ipv4.ip_forward = 1
net.ipv4.conf.all.rp_filter = 1
net.ipv4.conf.default.rp_filter = 1
net.ipv4.conf.all.accept_redirects = 0
net.ipv4.conf.default.accept_redirects = 0
net.ipv4.conf.all.send_redirects = 0
net.ipv4.conf.default.send_redirects = 0
net.ipv4.icmp_echo_ignore_broadcasts = 1
vm.swappiness = 10
EOF
  sysctl --system

  systemctl disable --now firewalld 2>/dev/null || true

  cat > /etc/sysconfig/nftables.conf <<EOF
flush ruleset

table inet filter {
    chain input {
        type filter hook input priority filter; policy drop;

        iifname "lo" accept
        ct state established,related accept
        ct state invalid drop

        ip protocol icmp icmp type { echo-request, destination-unreachable, time-exceeded, parameter-problem } limit rate 10/second accept
        ip6 nexthdr icmpv6 icmpv6 type { echo-request, destination-unreachable, packet-too-big, time-exceeded, parameter-problem, nd-neighbor-solicit, nd-neighbor-advert, nd-router-advert } limit rate 10/second accept

        tcp dport 22 accept
        udp dport 1194 accept

        iifname "tun*" udp dport 53 accept
        iifname "tun*" tcp dport 53 accept
    }

    chain forward {
        type filter hook forward priority filter; policy drop;

        ct state established,related accept
        ct state invalid drop

        iifname "tun*" oifname "${primary_iface}" accept
    }

    chain output {
        type filter hook output priority filter; policy accept;
    }
}

table ip nat {
    chain postrouting {
        type nat hook postrouting priority srcnat; policy accept;

        ip saddr 10.8.0.0/24 oifname "${primary_iface}" masquerade
    }
}
EOF
  chmod 600 /etc/sysconfig/nftables.conf
  systemctl enable --now nftables
  nft -f /etc/sysconfig/nftables.conf
}

setup_dnsmasq() {
  echo "--- Configuring dnsmasq ad-blocking (bound to localhost & tun0) ---"
  mkdir -p /etc/dnsmasq.d
  rm -f /etc/dnsmasq.d/blocklist.hosts

  local blocklist_file="/etc/dnsmasq-blocklist.hosts"
  local raw_hosts
  raw_hosts="$(mktemp /tmp/stevenblack.XXXXXX)"
  if secure_curl --connect-timeout 5 --max-time 20 \
    "https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts" -o "$raw_hosts"; then
    grep -E '^0\.0\.0\.0 [a-zA-Z0-9.-]+$' "$raw_hosts" > "$blocklist_file" || true
    chmod 644 "$blocklist_file"
    echo "Loaded $(wc -l < "$blocklist_file") blocked domains into ${blocklist_file}"
  else
    echo "WARNING: Failed to download ad-block hosts list; continuing without blocklist." >&2
    : > "$blocklist_file"
  fi
  rm -rf "$raw_hosts"

  if [ -f /etc/dnsmasq.conf ] && [ ! -f /etc/dnsmasq.conf.orig ]; then
    cp /etc/dnsmasq.conf /etc/dnsmasq.conf.orig
  fi

  cat > /etc/dnsmasq.conf <<EOF
conf-dir=/etc/dnsmasq.d,*.conf
EOF

  cat > /etc/dnsmasq.d/sevenminutevpn.conf <<EOF
listen-address=127.0.0.1,10.8.0.1
bind-dynamic
no-resolv
server=${UPSTREAM_DNS_1}
server=${UPSTREAM_DNS_2}
domain-needed
bogus-priv
stop-dns-rebind
addn-hosts=${blocklist_file}
cache-size=4096
EOF

  systemctl enable --now dnsmasq || {
    journalctl -u dnsmasq -n 40 --no-pager >&2 || true
    exit 1
  }
  systemctl restart dnsmasq || {
    journalctl -u dnsmasq -n 40 --no-pager >&2 || true
    exit 1
  }
}

setup_sshd_pqc() {
  echo "--- Enabling post-quantum SSH key exchange (sshd) ---"
  if ! ssh -Q kex 2>/dev/null | grep -q "mlkem768x25519-sha256"; then
    echo "WARNING: sshd does not advertise mlkem768x25519-sha256; skipping SSH PQ config." >&2
    return 0
  fi

  mkdir -p /etc/ssh/sshd_config.d
  cat > /etc/ssh/sshd_config.d/10-pqc.conf <<'EOF'
KexAlgorithms mlkem768x25519-sha256,sntrup761x25519-sha512@openssh.com,sntrup761x25519-sha512,ecdh-sha2-nistp384,ecdh-sha2-nistp521,diffie-hellman-group16-sha512
EOF
  chmod 644 /etc/ssh/sshd_config.d/10-pqc.conf

  if sshd -t 2>/dev/null; then
    systemctl reload sshd || true
  else
    echo "WARNING: sshd -t failed with 10-pqc.conf; reverting to preserve SSH access." >&2
    rm -f /etc/ssh/sshd_config.d/10-pqc.conf
  fi
}

install_helpers_and_initial_client() {
  local myip="$1"
  echo "--- Installing client helper & generating initial profile (${INITIAL_CLIENT}) ---"
  chmod 755 "${SCRIPT_DIR}/vpn-client.sh" "${SCRIPT_DIR}/mkcliconf/mkcliconf.py"
  ln -sf "${SCRIPT_DIR}/vpn-client.sh" /usr/local/sbin/sevenminutevpn-client

  # Record server IP for future client generation
  echo "$myip" > /etc/openvpn/server/.public_ip
  chmod 600 /etc/openvpn/server/.public_ip

  mkdir -p "$CLIENT_OUT_DIR"
  chown "${TARGET_USER}:${TARGET_USER}" "$CLIENT_OUT_DIR"
  chmod 700 "$CLIENT_OUT_DIR"

  "${SCRIPT_DIR}/vpn-client.sh" add "$INITIAL_CLIENT" "$CLIENT_OUT_DIR" "$TARGET_USER"
}

main() {
  check_os_and_openssl
  local myip
  myip="$(detect_public_ip)"
  echo "Detected public IPv4: $myip"

  install_openvpn
  setup_pki_and_server "$myip"
  setup_networking_and_firewall
  systemctl enable openvpn-server@server
  systemctl restart openvpn-server@server || {
    journalctl -u openvpn-server@server -n 40 --no-pager >&2 || true
    exit 1
  }
  setup_dnsmasq
  setup_sshd_pqc
  install_helpers_and_initial_client "$myip"

  printf "\n====================================================================\n"
  printf " SevenMinuteVPN (AL2023 + OpenVPN %s + X25519MLKEM768) READY!\n" "$OPENVPN_VERSION"
  printf "====================================================================\n"
  printf " Open firewall port: 1194/UDP (Lightsail Networking / EC2 SG)\n"
  printf "   (Port 443 is NOT needed - no web server is installed)\n\n"
  printf " Client profile created:\n"
  printf "   %s/%s-%s.ovpn\n\n" "$CLIENT_OUT_DIR" "$INITIAL_CLIENT" "$myip"
  printf " Fetch via SCP:\n"
  printf "   scp %s@%s:%s/%s-%s.ovpn .\n\n" "$TARGET_USER" "$myip" "$CLIENT_OUT_DIR" "$INITIAL_CLIENT" "$myip"
  printf " Manage clients:\n"
  printf "   sudo sevenminutevpn-client add <name>\n"
  printf "   sudo sevenminutevpn-client revoke <name>\n"
  printf "   sudo sevenminutevpn-client list\n"
  printf "====================================================================\n"
}

main "$@"
