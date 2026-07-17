"""Structured, non-sensitive certificate inspection results."""

from dataclasses import dataclass, field
from datetime import datetime
from enum import Enum


class CertificateRole(str, Enum):
    CA = "ca"
    SERVER = "server"
    CLIENT = "client"
    UNKNOWN = "unknown"


class TestStatus(str, Enum):
    __test__ = False
    PASS = "PASS"
    FAIL = "FAIL"
    WARNING = "WARNING"
    NOT_RUN = "NOT RUN"
    NOT_APPLICABLE = "NOT APPLICABLE"


@dataclass(frozen=True)
class CertificateSummary:
    role: CertificateRole
    subject_common_name: str
    subject: str
    issuer_common_name: str
    issuer: str
    serial_number: str
    not_before: datetime | None
    not_after: datetime | None
    remaining_days: int | None
    currently_valid: bool
    not_yet_valid: bool
    expired: bool
    public_key_algorithm: str
    public_key_size: int | None
    signature_algorithm: str
    is_ca: bool
    basic_constraints_critical: bool
    key_usage: tuple[str, ...] = ()
    extended_key_usage: tuple[str, ...] = ()
    dns_sans: tuple[str, ...] = ()
    ip_sans: tuple[str, ...] = ()
    subject_key_identifier: str = ""
    authority_key_identifier: str = ""
    sha256_fingerprint: str = ""
    self_signed: bool = False
    path_length: int | None = None


@dataclass(frozen=True)
class CertificateTest:
    name: str
    status: TestStatus
    explanation: str
    corrective_action: str = ""


@dataclass
class InspectionResult:
    selected_role: CertificateRole
    summary: CertificateSummary
    tests: list[CertificateTest] = field(default_factory=list)
    advanced_details: str = ""
    selected_file_type: str = ""

    @property
    def detected_role_text(self) -> str:
        if self.summary.role == CertificateRole.CA:
            return "Root CA" if self.summary.self_signed else "Intermediate CA"
        return self.summary.role.value.title()

    @property
    def overall_status(self) -> TestStatus:
        statuses = {test.status for test in self.tests if not test.name.startswith("Overall")}
        if TestStatus.FAIL in statuses:
            return TestStatus.FAIL
        if TestStatus.WARNING in statuses:
            return TestStatus.WARNING
        return TestStatus.PASS
