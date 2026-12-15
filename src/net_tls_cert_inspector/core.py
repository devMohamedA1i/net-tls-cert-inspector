"""X.509 PEM certificate inspection via a minimal DER parser."""

from __future__ import annotations

import base64
import ipaddress
import re
from datetime import UTC, datetime
from pathlib import Path

OID_NAMES = {
    "2.5.4.3": "CN",
    "2.5.4.6": "C",
    "2.5.4.7": "L",
    "2.5.4.8": "ST",
    "2.5.4.10": "O",
    "2.5.4.11": "OU",
    "2.5.4.5": "serialNumber",
    "1.2.840.113549.1.9.1": "emailAddress",
}
SIG_ALGORITHMS = {
    "1.2.840.113549.1.1.11": "sha256WithRSAEncryption",
    "1.2.840.113549.1.1.12": "sha384WithRSAEncryption",
    "1.2.840.113549.1.1.13": "sha512WithRSAEncryption",
    "1.2.840.113549.1.1.5": "sha1WithRSAEncryption",
    "1.2.840.10045.4.3.2": "ecdsa-with-SHA256",
    "1.2.840.10045.4.3.3": "ecdsa-with-SHA384",
}
EC_CURVES = {
    "1.2.840.10045.3.1.7": ("prime256v1", 256),
    "1.3.132.0.34": ("secp384r1", 384),
    "1.3.132.0.35": ("secp521r1", 521),
}
PEM_RE = re.compile(r"-----BEGIN CERTIFICATE-----(.+?)-----END CERTIFICATE-----", re.S)


def _read_tlv(data, offset):
    if offset >= len(data):
        raise ValueError("truncated DER")
    tag = data[offset]
    offset += 1
    if offset >= len(data):
        raise ValueError("truncated DER length")
    first = data[offset]
    offset += 1
    if first & 0x80:
        count = first & 0x7F
        if count == 0 or count > 4 or offset + count > len(data):
            raise ValueError("invalid DER length")
        length = int.from_bytes(data[offset : offset + count], "big")
        offset += count
    else:
        length = first
    content = data[offset : offset + length]
    if len(content) != length:
        raise ValueError("truncated DER content")
    return tag, content, offset + length


def _children(content):
    out = []
    offset = 0
    while offset < len(content):
        tag, value, next_offset = _read_tlv(content, offset)
        out.append((tag, value))
        offset = next_offset
    return out


def _decode_oid(content):
    if not content:
        return ""
    parts = [content[0] // 40, content[0] % 40]
    value = 0
    for byte in content[1:]:
        value = (value << 7) | (byte & 0x7F)
        if not byte & 0x80:
            parts.append(value)
            value = 0
    return ".".join(str(p) for p in parts)


def _parse_time(tag, content):
    text = content.decode("ascii")
    if tag == 0x17:  # UTCTime
        year = int(text[0:2])
        year += 2000 if year < 50 else 1900
        rest = text[2:]
    else:  # GeneralizedTime
        year = int(text[0:4])
        rest = text[4:]
    month, day = int(rest[0:2]), int(rest[2:4])
    hour, minute = int(rest[4:6]), int(rest[6:8])
    second = int(rest[8:10]) if len(rest) >= 10 and rest[8:10].isdigit() else 0
    return datetime(year, month, day, hour, minute, second, tzinfo=UTC)


def _decode_string(tag, content):
    encoding = {0x0C: "utf-8", 0x13: "ascii", 0x16: "ascii", 0x14: "latin-1"}.get(tag, "utf-8")
    return content.decode(encoding, errors="replace")


def _parse_name(content):
    rdns = []
    for set_tag, set_content in _children(content):
        if set_tag != 0x31:
            continue
        parts = []
        for _seq_tag, seq_content in _children(set_content):
            pair = _children(seq_content)
            if len(pair) != 2:
                continue
            oid = _decode_oid(pair[0][1])
            label = OID_NAMES.get(oid, oid)
            value = _decode_string(pair[1][0], pair[1][1])
            parts.append(f"{label}={value}")
        if parts:
            rdns.append("+".join(parts))
    return ", ".join(rdns)


def _parse_extensions(content):
    sans = []
    is_ca = False
    key_usage = []
    for ext_tag, ext_content in _children(content):
        if ext_tag != 0x30:
            continue
        fields = _children(ext_content)
        if not fields:
            continue
        oid = _decode_oid(fields[0][1])
        value_field = fields[-1]
        raw = value_field[1]
        if oid == "2.5.29.17":
            wrapped = _children(raw)
            entries = _children(wrapped[0][1]) if wrapped and wrapped[0][0] == 0x30 else wrapped
            for name_tag, name_content in entries:
                if name_tag == 0x82:
                    sans.append(name_content.decode("ascii", errors="replace"))
                elif name_tag == 0x87:
                    sans.append(str(ipaddress.ip_address(name_content)))
        elif oid == "2.5.29.19":
            wrapped = _children(raw)
            inner = _children(wrapped[0][1]) if wrapped and wrapped[0][0] == 0x30 else wrapped
            if inner and inner[0][0] == 0x01:
                is_ca = inner[0][1] not in (b"\x00", b"")
        elif oid == "2.5.29.15":
            bit_fields = _children(raw)
            if bit_fields and bit_fields[0][0] == 0x03:
                bits = bit_fields[0][1]
                names = [
                    "digitalSignature",
                    "nonRepudiation",
                    "keyEncipherment",
                    "dataEncipherment",
                    "keyAgreement",
                    "keyCertSign",
                    "cRLSign",
                    "encipherOnly",
                    "decipherOnly",
                ]
                payload = bits[1:]
                for i, name in enumerate(names):
                    byte = payload[i // 8] if i // 8 < len(payload) else 0
                    if byte >> (7 - i % 8) & 1:
                        key_usage.append(name)
    return sans, is_ca, key_usage


def _parse_spki(content):
    children = _children(content)
    alg_oid = ""
    bits = 0
    algorithm = "unknown"
    if children:
        alg_children = _children(children[0][1])
        if alg_children:
            alg_oid = _decode_oid(alg_children[0][1])
    if alg_oid == "1.2.840.10045.2.1":
        algorithm = "EC"
        if len(alg_children) > 1:
            curve_oid = _decode_oid(alg_children[1][1])
            bits = EC_CURVES.get(curve_oid, ("", 0))[1]
    elif alg_oid == "1.2.840.113549.1.1.1":
        algorithm = "RSA"
        if len(children) > 1:
            public = children[1][1]
            if public and public[0] == 0:
                key_content = public[1:]
                _tag, key_seq, _end = _read_tlv(key_content, 0)
                numbers = _children(key_seq)
                if numbers:
                    modulus = int.from_bytes(numbers[0][1], "big")
                    bits = modulus.bit_length()
    return {"algorithm": algorithm, "bits": bits, "oid": alg_oid}


def inspect_der(der, now=None):
    now = now or datetime.now(UTC)
    top = _children(bytes(der))
    if not top or top[0][0] != 0x30:
        raise ValueError("certificate is not a DER SEQUENCE")
    certificate = _children(top[0][1])
    if len(certificate) < 3:
        raise ValueError("malformed certificate structure")
    tbs = _children(certificate[0][1])
    index = 0
    if tbs and tbs[0][0] == 0xA0:
        index = 1
    serial = int.from_bytes(tbs[index][1], "big") if index < len(tbs) else 0
    index += 2  # skip serial + signature algorithm; next is issuer
    issuer = _parse_name(tbs[index][1])
    index += 1
    validity = _children(tbs[index][1])
    not_before = _parse_time(validity[0][0], validity[0][1])
    not_after = _parse_time(validity[1][0], validity[1][1])
    index += 1
    subject = _parse_name(tbs[index][1])
    index += 1
    key_info = _parse_spki(tbs[index][1])
    index += 1
    sans, is_ca, key_usage = [], False, []
    for tag, content in tbs[index:]:
        if tag == 0xA3:
            inner = _children(content)
            if inner:
                sans, is_ca, key_usage = _parse_extensions(inner[0][1])
    sig_children = _children(certificate[1][1])
    sig_oid = _decode_oid(sig_children[0][1]) if sig_children else ""
    days_remaining = (not_after - now).days
    if now > not_after:
        status = "expired"
    elif days_remaining <= 30:
        status = "expiring-soon"
    else:
        status = "valid"
    return {
        "subject": subject,
        "issuer": issuer,
        "serial": hex(serial),
        "not_before": not_before.isoformat(),
        "not_after": not_after.isoformat(),
        "days_remaining": days_remaining,
        "status": status,
        "san": sans,
        "is_ca": is_ca,
        "key_usage": key_usage,
        "key": key_info,
        "signature_algorithm": SIG_ALGORITHMS.get(sig_oid, sig_oid),
        "self_signed_guess": subject == issuer,
    }


def pem_to_der(pem_text):
    match = PEM_RE.search(str(pem_text))
    if not match:
        raise ValueError("no CERTIFICATE block found")
    return base64.b64decode(re.sub(r"\s+", "", match.group(1)))


def inspect_pem(pem_text, now=None):
    return inspect_der(pem_to_der(pem_text), now=now)


def inspect_chain(pem_text, now=None):
    blocks = PEM_RE.findall(str(pem_text))
    if len(blocks) <= 1:
        return [inspect_pem(pem_text, now=now)]
    return [inspect_der(base64.b64decode(re.sub(r"\s+", "", b)), now=now) for b in blocks]


def inspect_file(path, now=None):
    text = Path(path).read_text(encoding="utf-8")
    return inspect_chain(text, now=now)
