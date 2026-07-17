from dataclasses import dataclass, field
from datetime import datetime, timezone


@dataclass
class CertificateInfo:
    subject: dict[str, str] = field(default_factory=dict)
    issuer: dict[str, str] = field(default_factory=dict)
    serial_number: str = ""
    version: str = ""
    signature_algorithm: str = ""
    public_key_algorithm: str = ""
    public_key_size: int = 0
    not_before: str = ""
    not_after: str = ""
    dns_sans: list[str] = field(default_factory=list)
    ip_sans: list[str] = field(default_factory=list)
    fingerprint: str = ""
    is_ca: bool = False
    basic_constraints_critical: bool = False
    key_usage: list[str] = field(default_factory=list)
    extended_key_usage: list[str] = field(default_factory=list)
    subject_key_identifier: str = ""
    authority_key_identifier: str = ""
    text: str = ""
    pem: str = ""
    path_length: int | None = None

    @staticmethod
    def parse_openssl_date(value: str) -> datetime | None:
        try:
            return datetime.strptime(value, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
        except ValueError:
            return None

    def remaining_days(self, now: datetime | None = None) -> int | None:
        try:
            end = self.parse_openssl_date(self.not_after)
            if end is None:
                return None
            return (end - (now or datetime.now(timezone.utc))).days
        except (TypeError, ValueError):
            return None
