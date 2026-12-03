# sevenminutevpn

Build a hardened, post-quantum **OpenVPN 2.7** server with DNS ad-blocking on **Amazon Linux 2023** (Amazon Lightsail or EC2) in minutes.

> **Companion Book Note:** This repository began as the companion codebase for [The Seven Minute Server: Build Your Own VPN](https://www.amazon.com/Minute-Server-Build-Your-Own/dp/1545371016). `master` has been modernized for Amazon Linux 2023, OpenVPN 2.7, and post-quantum TLS 1.3 (`X25519MLKEM768`). If you are following the original book edition (Amazon Linux 2 / Ubuntu 16.04 / Apache config server / ChromeOS ONC), the exact original code is archived on the [`legacy-book-edition`](https://github.com/jenh/sevenminutevpn/tree/legacy-book-edition) branch (tag `v1-book`).

## Security Architecture

- **Post-Quantum Key Exchange:** Compiles the latest stable **OpenVPN 2.7+** release (auto-discovered at deploy time and GPG-verified against OpenVPN's release signing key) linked against Amazon Linux 2023's **OpenSSL 3.5+** and strictly enforces **TLS 1.3** with **`X25519MLKEM768`** (`tls-groups X25519MLKEM768`) and `TLS_AES_256_GCM_SHA384:TLS_CHACHA20_POLY1305_SHA256`.
- **Quantum-Resistant Control Channel:** Uses **`tls-crypt-v2`** with unique per-client wrapped keys (hiding TLS handshakes, preventing DoS/port-scanning, and wrapping handshakes in 256-bit symmetric encryption).
- **Modern PKI & Data Channel:** Uses **ECDSA (`secp384r1` / SHA-384)** via pinned Easy-RSA `v3.2.7`, **AES-256-GCM / ChaCha20-Poly1305** AEAD data ciphers, compression disabled (`allow-compression no`), `duplicate-cn` enabled (so one `client1` `.ovpn` works across all your devices with zero per-device identifiers), and an active CRL (`crl-verify`) for rotation if needed.
- **Minimal Attack Surface:** **No web server** is installed. Client `.ovpn` profiles are written with `0600` permissions to `~/vpn-clients/` for retrieval via `scp` or SSH, and `sshd` is configured to prefer post-quantum key exchange (`mlkem768x25519-sha256`, `sntrup761x25519-sha512@openssh.com`).
- **Host Firewall & DNS Privacy:** `nftables` enforces a default-deny inbound policy (only `22/tcp` and `1194/udp` exposed externally; `53` restricted to `tun*`), dynamically detects the primary network interface for NAT, and runs `dnsmasq` with StevenBlack's blocklist bound strictly to `127.0.0.1` and `10.8.0.1` without modifying `/etc/hosts`.

> **Supported OS:** Amazon Linux 2023 on Amazon Lightsail and EC2. (`ubuntu-vpn.sh` is legacy and currently unmaintained.)

---

## Client Compatibility

Because the server strictly requires `X25519MLKEM768` + TLS 1.3 + `tls-crypt-v2`, clients must use an OpenSSL 3.5+ stack:
- **macOS:** Tunnelblick (current 2026+ releases bundling OpenVPN 2.7 + OpenSSL 3.5+)
- **iOS:** OpenVPN Connect 3.7.4+ (OpenVPN Core 3.11.8 + OpenSSL 3.5.8 LTS). Recommended: enable **Settings → Advanced Settings → Block IPv6** in the app to prevent dual-stack IPv6 leaks.
- **Linux / Windows:** OpenVPN 2.7+ built with OpenSSL 3.5+

---

## Instructions

### Option 1: Amazon Lightsail Launch Script (Recommended)

1. Log into [Amazon Lightsail](https://lightsail.aws.amazon.com) and click **Create instance**.
2. Select **Linux/Unix** → **OS Only** → **Amazon Linux 2023**.
3. Expand **Add launch script** and paste the contents of `launchscript.sh`.
   - *(If testing a non-default branch before merging, add `export VPN_BRANCH=<branch-name>` right after `set -euo pipefail`.)*
4. Name your instance and click **Create instance**.
5. Go to **Manage → Networking → IPv4 Firewall** and add:
   - **Custom UDP** port **1194** (OpenVPN)
   - Keep **SSH (TCP 22)** enabled (restrict source IP to your own IP if possible!).
   - *(Port 443/HTTP is **not** required.)*
6. SSH into the instance (`ec2-user`) and watch the build log until completion:

   ```bash
   sudo tail -f /var/log/sevenminutevpn-build.log
   ```

7. Copy your initial client profile (`client1-<server_ip>.ovpn`) to your local machine with `scp`:

   ```bash
   scp ec2-user@<SERVER_IP>:~/vpn-clients/client1-<SERVER_IP>.ovpn .
   ```

8. Import the `.ovpn` file into Tunnelblick or OpenVPN Connect and connect!

### Option 2: Run Manually Over SSH

1. Launch an Amazon Linux 2023 instance (Lightsail or EC2), open **UDP 1194** in the firewall/security group, and SSH in as `ec2-user`.
2. Clone and run:

   ```bash
   sudo dnf install -y git
   git clone https://github.com/jenh/sevenminutevpn.git /opt/sevenminutevpn
   cd /opt/sevenminutevpn
   sudo ./build-vpn.sh
   ```

---

## Managing & Rotating Profiles

`duplicate-cn` is enabled by default so you can import the single `client1-<SERVER_IP>.ovpn` profile onto all of your devices (laptops and phones) with no per-device labels stored on the server.

Once you've copied `client1-<SERVER_IP>.ovpn` off the server via `scp`, you can remove the server-side copy:

```bash
ssh ec2-user@<SERVER_IP> 'rm -f ~/vpn-clients/*.ovpn'
```

If a device is ever lost and you need to rotate to a fresh shared profile:

```bash
sudo sevenminutevpn-client add client2
sudo sevenminutevpn-client revoke client1
```

*(If you ever prefer per-device isolation instead, remove `duplicate-cn` from `/etc/openvpn/server/server.conf`, restart `openvpn-server@server`, and issue separate profiles with `sudo sevenminutevpn-client add <name>`.)*

### Using an EC2 Elastic IP

- Launch an **Amazon Linux 2023 EC2** instance with **Auto-assign public IP** enabled, open **UDP 1194** and **TCP 22** in the Security Group, and attach your Elastic IP right after launch (or before running `build-vpn.sh` manually).
- If `build-vpn.sh` finishes before you attach the Elastic IP, update the stored IP and edit `remote <OLD_IP> 1194` → `remote <ELASTIC_IP> 1194` in your `.ovpn`:

  ```bash
  echo "<ELASTIC_IP>" | sudo tee /etc/openvpn/server/.public_ip
  ```

### Verify Post-Quantum Handshake

```bash
sudo journalctl -u openvpn-server@server -n 100 --no-pager | grep -iE "TLSv1.3|MLKEM|Control Channel"
```
