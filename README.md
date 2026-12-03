# pqscan

A TLS / post-quantum cryptography (PQC) readiness scanner — a research prototype.

Point it at a host and it reports the server's TLS configuration in a form you
can drop straight into a cryptographic inventory ("crypto inventory" /
CBOM-style worksheet):

1. TLS version and cipher suite
2. Certificate chain details (signature algorithm, public-key type and size,
   days remaining, SANs)
3. Whether hybrid post-quantum key exchange is supported
   (**X25519MLKEM768** / **SecP256r1MLKEM768**)

Japanese README: [README.ja.md](README.ja.md)

## Requirements

- Python 3.10+
- [`cryptography`](https://cryptography.io/) (pyca)
- **OpenSSL 3.5 or later** on the client side for the PQC check
  (pqscan drives `openssl s_client -groups ...` as its probing engine;
  without it, the certificate/TLS checks still work and the PQC verdict is
  reported as "unknown")

## Usage

```bash
python3 -m venv .venv && .venv/bin/pip install cryptography

.venv/bin/python pqscan.py example.com
.venv/bin/python pqscan.py a.example b.example --json out.json --csv out.csv
.venv/bin/python pqscan.py example.com --openssl /path/to/openssl35/bin/openssl
```

Example output:

```
== 127.0.0.1:18443
   TLS            : TLSv1.3 / TLS_AES_256_GCM_SHA384
   PQC hybrid     : supported (X25519MLKEM768=OK, SecP256r1MLKEM768=NG)
   Certificate    : sha256WithRSAEncryption / RSA 2048bit / 89 days left
```

- Behind an HTTP proxy, pqscan uses the `https_proxy` environment variable
  (HTTP CONNECT). Use `--no-proxy` to force a direct connection.
- Results can be exported as CSV / JSON for inventory worksheets.

## Known limitations

- If you run pqscan behind a TLS-terminating proxy, the results describe the
  proxy, not the origin server. Run it from a network with a direct path to
  the target to measure the server itself.
- The PQC verdict is probe-based ("can a connection be established with only
  this group enabled?"), which is the same approach as `openssl s_client`.
  An early version produced a false positive because `s_client` prints
  "Verify return code: 0" even on handshake failure; the verdict now requires
  the negotiated group name to match exactly. See `RESEARCH_LOG.md`.

## License

MIT — see [LICENSE](LICENSE).
