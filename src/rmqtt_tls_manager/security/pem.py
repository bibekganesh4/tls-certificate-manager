"""Strict PEM validation and normalisation helpers."""

import re
from pathlib import Path

from ..exceptions import InvalidCertificateError, InvalidPrivateKeyError
from .secure_paths import atomic_write

CERT_PATTERN = re.compile(
    rb"\A-----BEGIN CERTIFICATE-----\n(?:[A-Za-z0-9+/=]+\n)+-----END CERTIFICATE-----\n\Z"
)
KEY_PATTERN = re.compile(
    rb"\A-----BEGIN (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----\n(?:[A-Za-z0-9+/=]+\n)+-----END (?:RSA |EC |ENCRYPTED )?PRIVATE KEY-----\n\Z"
)


def normalise_pem_bytes(data: bytes) -> bytes:
    if not data:
        raise ValueError("PEM file is empty")
    if data.startswith(b"\xef\xbb\xbf"):
        raise ValueError("PEM files must not contain a UTF-8 BOM")
    normalised = data.replace(b"\r\n", b"\n").replace(b"\r", b"\n").rstrip(b"\n") + b"\n"
    if b"\x00" in normalised:
        raise ValueError("PEM file contains invalid binary data")
    return normalised


def validate_certificate_pem(path: Path, allow_chain: bool = False) -> bytes:
    data = normalise_pem_bytes(path.read_bytes())
    blocks = re.findall(rb"-----BEGIN CERTIFICATE-----\n.*?-----END CERTIFICATE-----\n", data, re.S)
    if not blocks or (not allow_chain and len(blocks) != 1) or b"PRIVATE KEY" in data:
        raise InvalidCertificateError("Expected a standard PEM certificate")
    if b"".join(blocks) != data or any(not CERT_PATTERN.fullmatch(block) for block in blocks):
        raise InvalidCertificateError("Malformed or unrelated PEM content")
    return data


def validate_private_key_pem(path: Path) -> bytes:
    data = normalise_pem_bytes(path.read_bytes())
    if data.count(b"-----BEGIN ") != 1 or b"CERTIFICATE" in data or not KEY_PATTERN.fullmatch(data):
        raise InvalidPrivateKeyError("Expected exactly one standard PEM private key")
    return data


def normalise_pem_file(path: Path, mode: int) -> None:
    atomic_write(path, normalise_pem_bytes(path.read_bytes()), mode)
