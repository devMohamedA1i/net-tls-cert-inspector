# net-tls-cert-inspector

Parses X.509 PEM certificates (minimal DER reader, no crypto dependency) reporting SANs, expiry windows, key strength, and CA flags. Built with Python for networking, protocols, proxies, and parsers, it is designed to run locally and be exercised entirely offline in tests.

## Problem

Certificate questions — SANs, expiry, key size, chain — usually need openssl. This inspector decodes the DER structure directly: names, validity, SPKI, and extensions.

## Quickstart

1. Install:

```bash
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
```

2. Inspect a certificate:

```bash
net-tls-cert-inspector cert.pem --json
```

3. Fail CI when expired:

```bash
net-tls-cert-inspector cert.pem --fail-on-expired
```

## Architecture

A small TLV reader walks Certificate → TBSCertificate → validity/subject/SPKI/extensions. RSA bits come from the modulus, EC bits from the curve OID; SANs decode dNSName/iPAddress general names; status is `valid`/`expiring-soon` (≤30d)/`expired` against an injectable clock.

## Usage

```python
from net_tls_cert_inspector import inspect_file

chain = inspect_file("cert.pem")
print(chain[0]["san"], chain[0]["status"])
```

CLI flags: positional `cert`, `--now ISO`, `--json`, and `--fail-on-expired`.

## License

Apache-2.0. See [LICENSE](LICENSE).
