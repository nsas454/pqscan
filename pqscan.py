#!/usr/bin/env python3
"""pqscan - TLS / 耐量子暗号（PQC）対応スキャナ（研究用プロトタイプ）

使い方:
    python pqscan.py example.com [example.org ...]
    python pqscan.py example.com --json out.json --csv out.csv
    python pqscan.py example.com --openssl /path/to/openssl-3.5/bin/openssl

調べること:
    1. TLSバージョンと通常接続で交渉された鍵交換グループ
    2. 証明書チェーン（署名アルゴリズム・公開鍵・鍵長・有効期限・SAN）
    3. ハイブリッドPQC鍵交換（X25519MLKEM768 / SecP256r1MLKEM768）が通るか
       ※ クライアント側に OpenSSL 3.5 以降が必要。古い場合はその旨を報告する
"""

from __future__ import annotations

import argparse
import base64
import csv
import json
import os
import socket
import ssl
import subprocess
import sys
from datetime import datetime, timezone
from urllib.parse import urlparse

from cryptography import x509
from cryptography.hazmat.primitives.asymmetric import ec, ed448, ed25519, rsa, dsa
from cryptography.x509.oid import NameOID

HYBRID_GROUPS = ["X25519MLKEM768", "SecP256r1MLKEM768"]
DEFAULT_OPENSSL_CANDIDATES = [
    os.path.expanduser("~/workspace/tools/openssl35/bin/openssl"),
    "openssl",
]


def find_openssl(explicit: str | None) -> tuple[str | None, str]:
    """OpenSSL 3.5以上のバイナリを探す。見つからなければ (None, 理由)。"""
    candidates = [explicit] if explicit else DEFAULT_OPENSSL_CANDIDATES
    best = None
    for path in candidates:
        if not path:
            continue
        try:
            out = subprocess.run(
                [path, "version"], capture_output=True, text=True, timeout=10
            )
        except (FileNotFoundError, subprocess.TimeoutExpired):
            continue
        version_line = out.stdout.strip()
        if best is None:
            best = (path, version_line)
        # "OpenSSL 3.5.4 ..." のような形式からメジャー.マイナーを取る
        try:
            ver = version_line.split()[1]
            major, minor = (int(x) for x in ver.split(".")[:2])
        except Exception:
            continue
        if (major, minor) >= (3, 5):
            return path, version_line
    if best:
        return None, f"OpenSSL 3.5以降が見つかりません（検出: {best[1]} @ {best[0]}）"
    return None, "openssl コマンドが見つかりません"


def key_info(cert: x509.Certificate) -> tuple[str, int | None]:
    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        return "RSA", pub.key_size
    if isinstance(pub, ec.EllipticCurvePublicKey):
        return f"EC ({pub.curve.name})", pub.key_size
    if isinstance(pub, ed25519.Ed25519PublicKey):
        return "Ed25519", None
    if isinstance(pub, ed448.Ed448PublicKey):
        return "Ed448", None
    if isinstance(pub, dsa.DSAPublicKey):
        return "DSA", pub.key_size
    return type(pub).__name__, None


def open_tunnel(host: str, port: int, timeout: float, proxy: str | None) -> socket.socket:
    """対象ホストへのTCP接続を開く。プロキシ指定時は HTTP CONNECT トンネルを使う。"""
    if not proxy:
        return socket.create_connection((host, port), timeout=timeout)
    p = urlparse(proxy if "://" in proxy else "http://" + proxy)
    proxy_host = p.hostname or ""
    proxy_port = p.port or 3128
    sock = socket.create_connection((proxy_host, proxy_port), timeout=timeout)
    lines = [f"CONNECT {host}:{port} HTTP/1.1", f"Host: {host}:{port}"]
    if p.username:
        cred = base64.b64encode(
            f"{p.username}:{p.password or ''}".encode()
        ).decode()
        lines.append(f"Proxy-Authorization: Basic {cred}")
    sock.sendall(("\r\n".join(lines) + "\r\n\r\n").encode())
    buf = b""
    while b"\r\n\r\n" not in buf:
        chunk = sock.recv(4096)
        if not chunk:
            raise ConnectionError("プロキシが接続を閉じました")
        buf += chunk
    status_line = buf.split(b"\r\n", 1)[0].decode("latin-1")
    if " 200 " not in status_line:
        sock.close()
        raise ConnectionError(f"プロキシCONNECT失敗: {status_line}")
    return sock


def fetch_certs(host: str, port: int, timeout: float, proxy: str | None = None) -> dict:
    """通常のTLS接続で証明書チェーンと接続情報を取得する。"""
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    result: dict = {"host": host, "port": port}
    raw = open_tunnel(host, port, timeout, proxy)
    with raw:
        with ctx.wrap_socket(raw, server_hostname=host) as tls:
            result["tls_version"] = tls.version()
            cipher = tls.cipher()
            result["cipher"] = cipher[0] if cipher else None
            group = None
            if hasattr(tls, "group"):
                try:
                    group = tls.group()
                except Exception:
                    group = None
            result["negotiated_group"] = group
            der_list = tls.get_verified_chain() if hasattr(tls, "get_verified_chain") else []
            if not der_list:
                peer = tls.getpeercert(binary_form=True)
                der_list = [peer] if peer else []
    certs = []
    now = datetime.now(timezone.utc)
    for der in der_list:
        cert = x509.load_der_x509_certificate(der)
        ktype, ksize = key_info(cert)
        try:
            san = cert.extensions.get_extension_for_class(
                x509.SubjectAlternativeName
            ).value.get_values_for_type(x509.DNSName)
        except x509.ExtensionNotFound:
            san = []
        subject = cert.subject.get_attributes_for_oid(NameOID.COMMON_NAME)
        issuer = cert.issuer.get_attributes_for_oid(NameOID.COMMON_NAME)
        not_after = cert.not_valid_after_utc
        certs.append(
            {
                "subject_cn": subject[0].value if subject else "",
                "issuer_cn": issuer[0].value if issuer else "",
                "signature_algorithm": cert.signature_algorithm_oid._name,
                "public_key": ktype,
                "key_size": ksize,
                "not_before": cert.not_valid_before_utc.isoformat(),
                "not_after": not_after.isoformat(),
                "days_left": (not_after - now).days,
                "san": san,
            }
        )
    result["certificates"] = certs
    return result


def try_group(openssl_bin: str, host: str, port: int, group: str, timeout: float, proxy: str | None = None) -> bool:
    """openssl s_client で特定の鍵交換グループだけを指定して接続を試す。"""
    cmd = [
        openssl_bin, "s_client",
        "-connect", f"{host}:{port}",
        "-servername", host,
        "-groups", group,
        "-tls1_3",
    ]
    if proxy:
        p = urlparse(proxy if "://" in proxy else "http://" + proxy)
        cmd += ["-proxy", f"{p.hostname}:{p.port or 3128}"]
        if p.username:
            cmd += ["-proxy_user", p.username, "-proxy_pass", p.password or ""]
    try:
        proc = subprocess.run(
            cmd, input="", capture_output=True, text=True, timeout=timeout + 5
        )
    except subprocess.TimeoutExpired:
        return False
    out = proc.stdout + proc.stderr
    # 成功判定は「Negotiated TLS1.3 group:」行に指定グループ名が実際に出た場合のみ。
    # （ハンドシェイク失敗時でも "Verify return code: 0" が出るため、それは使わない）
    if "handshake failure" in out.lower():
        return False
    for line in out.splitlines():
        if "Negotiated TLS1.3 group:" in line:
            negotiated = line.split(":", 1)[1].strip()
            return negotiated.lower() == group.lower()
    return False


def scan(host: str, port: int, openssl_bin: str | None, timeout: float, proxy: str | None = None) -> dict:
    result = fetch_certs(host, port, timeout, proxy)
    pqc: dict = {}
    if openssl_bin:
        for group in HYBRID_GROUPS:
            pqc[group] = try_group(openssl_bin, host, port, group, timeout, proxy)
        result["pqc_hybrid_supported"] = any(pqc.values())
    else:
        result["pqc_hybrid_supported"] = None
    result["pqc_groups"] = pqc
    leaf = result["certificates"][0] if result.get("certificates") else {}
    result["summary"] = {
        "signature_algorithm": leaf.get("signature_algorithm"),
        "public_key": leaf.get("public_key"),
        "key_size": leaf.get("key_size"),
        "cert_days_left": leaf.get("days_left"),
    }
    return result


def print_human(r: dict, openssl_note: str) -> None:
    s = r["summary"]
    print(f"== {r['host']}:{r['port']}")
    print(f"   TLS            : {r.get('tls_version')} / {r.get('cipher')}")
    print(f"   鍵交換グループ  : {r.get('negotiated_group') or '（取得できず）'}")
    pqc = r.get("pqc_hybrid_supported")
    if pqc is None:
        print(f"   PQCハイブリッド : 未判定（{openssl_note}）")
    else:
        detail = ", ".join(
            f"{g}={'OK' if ok else 'NG'}" for g, ok in r["pqc_groups"].items()
        )
        print(f"   PQCハイブリッド : {'対応' if pqc else '未対応'}（{detail}）")
    print(
        f"   証明書署名      : {s['signature_algorithm']} / 鍵 {s['public_key']}"
        f"{' ' + str(s['key_size']) + 'bit' if s['key_size'] else ''}"
        f" / 残り {s['cert_days_left']} 日"
    )
    print()


def main() -> int:
    parser = argparse.ArgumentParser(description="TLS/PQC対応スキャナ（研究用）")
    parser.add_argument("hosts", nargs="+", help="対象ホスト名（複数可）")
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--timeout", type=float, default=8.0)
    parser.add_argument("--openssl", default=None, help="OpenSSL 3.5以降のパス")
    parser.add_argument("--proxy", default=None,
                        help="HTTPプロキシ（例: http://proxy.example:3128）。省略時は環境変数 https_proxy を使う")
    parser.add_argument("--no-proxy", action="store_true", help="プロキシを使わず直接接続する")
    parser.add_argument("--json", dest="json_path", default=None)
    parser.add_argument("--csv", dest="csv_path", default=None)
    args = parser.parse_args()

    openssl_bin, openssl_note = find_openssl(args.openssl)
    if openssl_bin:
        print(f"OpenSSL engine: {openssl_note} @ {openssl_bin}\n")
    else:
        print(f"注意: {openssl_note}（PQC判定はスキップされます）\n")

    proxy = None
    if not args.no_proxy:
        proxy = args.proxy or os.environ.get("https_proxy") or os.environ.get("HTTPS_PROXY")
    if proxy:
        print(f"プロキシ経由で接続します: {urlparse(proxy if '://' in proxy else 'http://' + proxy).hostname}\n")

    results = []
    for host in args.hosts:
        try:
            r = scan(host, args.port, openssl_bin, args.timeout, proxy)
        except Exception as e:  # 接続失敗など
            print(f"== {host}:{args.port}\n   エラー: {e}\n")
            results.append({"host": host, "port": args.port, "error": str(e)})
            continue
        results.append(r)
        print_human(r, openssl_note)

    if args.json_path:
        with open(args.json_path, "w", encoding="utf-8") as f:
            json.dump(results, f, ensure_ascii=False, indent=2)
        print(f"JSONを書きました: {args.json_path}")
    if args.csv_path:
        with open(args.csv_path, "w", encoding="utf-8", newline="") as f:
            w = csv.writer(f)
            w.writerow(["host", "port", "tls_version", "cipher", "negotiated_group",
                        "pqc_hybrid_supported", "signature_algorithm", "public_key",
                        "key_size", "cert_days_left"])
            for r in results:
                if "error" in r:
                    w.writerow([r["host"], r["port"], "ERROR", r["error"]])
                    continue
                s = r["summary"]
                w.writerow([r["host"], r["port"], r.get("tls_version"), r.get("cipher"),
                            r.get("negotiated_group"), r.get("pqc_hybrid_supported"),
                            s["signature_algorithm"], s["public_key"], s["key_size"],
                            s["cert_days_left"]])
        print(f"CSVを書きました: {args.csv_path}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
