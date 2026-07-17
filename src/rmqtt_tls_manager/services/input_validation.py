import ipaddress
import re
from ..constants import MAX_RSA_KEY_SIZE, MIN_RSA_KEY_SIZE

DNS_RE = re.compile(
    r"^(?=.{1,253}\.?$)(?:\*\.)?(?!-)[A-Za-z0-9-]{1,63}(?<!-)(?:\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$"
)


def validate_dns(value: str) -> bool:
    return bool(DNS_RE.fullmatch(value.strip()))


def validate_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value.strip())
        return True
    except ValueError:
        return False


def validate_subject(subject) -> None:
    if not subject.common_name.strip() or any(c in subject.common_name for c in "\x00\r\n"):
        raise ValueError("A valid Common Name is required")
    if subject.country and not re.fullmatch(r"[A-Za-z]{2}", subject.country):
        raise ValueError("Country must be a two-letter code")


def validate_key_size(size: int) -> None:
    if not MIN_RSA_KEY_SIZE <= size <= MAX_RSA_KEY_SIZE:
        raise ValueError(
            f"RSA key size must be between {MIN_RSA_KEY_SIZE} and "
            f"{MAX_RSA_KEY_SIZE} bits"
        )
