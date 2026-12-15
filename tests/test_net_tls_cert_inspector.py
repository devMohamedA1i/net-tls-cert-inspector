import json
from datetime import UTC

from net_tls_cert_inspector import inspect_pem
from net_tls_cert_inspector.cli import main

PEM = (
    "-----BEGIN CERTIFICATE-----\n"
    "MIIDaDCCAlCgAwIBAgIUNdRVvrqiR4o63XmbgF6M3QjN+XowDQYJKoZIhvcNAQEL\n"
    "BQAwKjEVMBMGA1UEAwwMZXhhbXBsZS50ZXN0MREwDwYDVQQKDAhUZXN0IE9yZzAe\n"
    "Fw0yNjEyMDkxOTMwMjdaFw0zNjEyMDYxOTMwMjdaMCoxFTATBgNVBAMMDGV4YW1w\n"
    "bGUudGVzdDERMA8GA1UECgwIVGVzdCBPcmcwggEiMA0GCSqGSIb3DQEBAQUAA4IB\n"
    "DwAwggEKAoIBAQDS13LlT01ILE4iY2yLJ9dFnKsJCuNIdLe8xpYRWV6e0eSghfSM\n"
    "0YNdsMC+xcQGbUkKbf2bAJTktaS+1wKgjQn8NJlKcZSiDR8cQdVXK4FoGoE/fhxC\n"
    "U/0HWf8EmeWH4wjvFXqftQasdONgvtWaMFqhbeAIYDT6rUPzZTX3aklSXyRpNXBu\n"
    "XknUCg/Rgv+TEjjeuwutDfbzCsGAXXrLlGx6mhRmq956vExnSsuXFwANmQgkgk/P\n"
    "1vEe9wjJ5yC5xSW5EPX9xtZTAFu/1utMs0OhUAVC1oIbiz2dHv0mGCsRBhsSagSD\n"
    "s7T9cAyQN2xQNYQ74rCHNfBWOoWNDeUmDuUvAgMBAAGjgYUwgYIwHQYDVR0OBBYE\n"
    "FChSwCDQYthhjKAkxJ6vrx0GwKqFMB8GA1UdIwQYMBaAFChSwCDQYthhjKAkxJ6v\n"
    "rx0GwKqFMA8GA1UdEwEB/wQFMAMBAf8wLwYDVR0RBCgwJoIMZXhhbXBsZS50ZXN0\n"
    "ghB3d3cuZXhhbXBsZS50ZXN0hwR/AAABMA0GCSqGSIb3DQEBCwUAA4IBAQBc+J3V\n"
    "0E5jT+hAIJAFzdCVrWDUfZ/Ny/0Wi6JmQuWrcOullLJELsVraLKaUtaYG5nGAPE8\n"
    "/kqV0fgyDvSNEHMQ4y18dhkCFOTCNuapc0JaScVgNZ+xehZwvwrkG9AVlqh5M6e2\n"
    "/R1+axngN9K3KZx2pQotRzcOkaUe9vNghAAO1mlGtfMLwSHgKu0bZva4OR+4akh1\n"
    "l03Q9Gb6Yf3cr4aqN/Gwm3/ArqwlxDrlFeZT3K7RPAC/V4LsETt2uRTSCK9HEBgw\n"
    "dy5H+TEq+23i7s9CLaXjj+9ob/eYALBmY2Tqaq36Vx7kNmNaionkhZ2u+7pdtSDe\n"
    "x6/3hyF2RtjurJkT\n"
    "-----END CERTIFICATE-----\n"
)


def test_inspect_fixture():
    cert = inspect_pem(PEM)
    assert "example.test" in cert["subject"]
    assert "DNS" not in str(cert["san"])
    assert "example.test" in cert["san"]
    assert "www.example.test" in cert["san"]
    assert "127.0.0.1" in cert["san"]
    assert cert["key"] == {"algorithm": "RSA", "bits": 2048, "oid": "1.2.840.113549.1.1.1"}
    assert cert["signature_algorithm"] == "sha256WithRSAEncryption"
    assert cert["is_ca"] is True
    assert cert["not_after"] > cert["not_before"]


def test_cli(tmp_path, capsys):
    cert = tmp_path / "cert.pem"
    cert.write_text(PEM)
    assert main([str(cert), "--json"]) == 0
    payload = json.loads(capsys.readouterr().out)
    assert payload[0]["subject"].startswith("CN=example.test")


def test_expired_status():
    from datetime import datetime

    cert = inspect_pem(PEM, now=datetime(2099, 1, 1, tzinfo=UTC))
    assert cert["status"] == "expired"
