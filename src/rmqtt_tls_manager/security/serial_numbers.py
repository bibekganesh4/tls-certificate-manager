"""Cryptographically secure X.509 serial number generation."""

import secrets


def generate_serial_number() -> int:
    """Return a positive odd 159-bit serial, within RFC 5280's 20-octet limit."""
    serial = secrets.randbits(159) | (1 << 158) | 1
    return serial


def openssl_serial(serial: int) -> str:
    if serial <= 0:
        raise ValueError("Certificate serial number must be positive")
    return f"0x{serial:X}"
