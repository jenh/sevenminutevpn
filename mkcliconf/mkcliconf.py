#!/usr/bin/env python3
"""Build a hardened, self-contained .ovpn client profile for SevenMinuteVPN."""

import argparse
import os
import re
import sys

PEM_BLOCK_RE = re.compile(
    r"(-----BEGIN [A-Za-z0-9 -]+-----.*?-----END [A-Za-z0-9 -]+-----)",
    re.DOTALL,
)
CLIENT_NAME_RE = re.compile(r"^[A-Za-z0-9._-]+$")


def extract_pem(path: str) -> str:
    with open(path, "r", encoding="utf-8") as fh:
        content = fh.read()
    match = PEM_BLOCK_RE.search(content)
    if not match:
        raise ValueError(f"No valid PEM block found in {path}")
    return match.group(1).strip()


def parse_server_conf(conf_path: str) -> dict:
    settings = {
        "dev": "tun",
        "proto": "udp",
        "port": "1194",
        "data-ciphers": "AES-256-GCM:CHACHA20-POLY1305",
    }
    if not os.path.exists(conf_path):
        return settings

    with open(conf_path, "r", encoding="utf-8") as fh:
        for raw in fh:
            line = raw.strip()
            if not line or line.startswith("#") or line.startswith(";"):
                continue
            parts = line.split(None, 1)
            if len(parts) < 2:
                continue
            key, val = parts[0], parts[1].strip()
            if key in settings:
                settings[key] = val
    return settings


def build_ovpn(
    client: str,
    remote: str,
    conf_path: str,
    keystore: str,
    output_path: str,
) -> None:
    if not CLIENT_NAME_RE.match(client) or client in {"server", "ca"}:
        raise ValueError(f"Invalid client name: {client!r}")

    cfg = parse_server_conf(conf_path)
    ca_pem = extract_pem(os.path.join(keystore, "ca.crt"))
    cert_pem = extract_pem(os.path.join(keystore, "issued", f"{client}.crt"))
    key_pem = extract_pem(os.path.join(keystore, "private", f"{client}.key"))
    tc2_pem = extract_pem(os.path.join(keystore, "tls-crypt-v2", f"{client}.key"))

    profile = f"""# SevenMinuteVPN client profile ({client})
# Enforces TLS 1.3 + X25519MLKEM768 (server-side) + tls-crypt-v2
client
dev {cfg['dev']}
proto {cfg['proto']}
remote {remote} {cfg['port']}
resolv-retry infinite
redirect-gateway def1
nobind
persist-key
persist-tun
remote-cert-tls server
tls-version-min 1.3
data-ciphers {cfg['data-ciphers']}
# Keep verb 3 while verifying setup; set verb 0 once tested for minimal client logging.
verb 3

<ca>
{ca_pem}
</ca>
<cert>
{cert_pem}
</cert>
<key>
{key_pem}
</key>
<tls-crypt-v2>
{tc2_pem}
</tls-crypt-v2>
"""

    os.makedirs(os.path.dirname(os.path.abspath(output_path)), exist_ok=True)
    flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0)
    fd = os.open(output_path, flags, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as out_fh:
        out_fh.write(profile)


def main() -> int:
    parser = argparse.ArgumentParser(
        description="Generate a hardened per-client .ovpn profile (Python 3)"
    )
    parser.add_argument("--client", default="client1", help="Client certificate name")
    parser.add_argument("--remote", required=True, help="Server public IP or DNS name")
    parser.add_argument(
        "-c",
        "--config",
        default="/etc/openvpn/server/server.conf",
        help="Path to server.conf",
    )
    parser.add_argument(
        "-k",
        "--keystore",
        default="/etc/openvpn/easy-rsa/pki",
        help="Path to Easy-RSA PKI directory",
    )
    parser.add_argument(
        "-o",
        "--output",
        help="Output .ovpn file path (default: <client>-<remote>.ovpn)",
    )
    args = parser.parse_args()

    out_path = args.output or f"{args.client}-{args.remote}.ovpn"
    build_ovpn(
        client=args.client,
        remote=args.remote,
        conf_path=args.config,
        keystore=args.keystore.rstrip("/"),
        output_path=out_path,
    )
    print(f"Generated: {out_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
