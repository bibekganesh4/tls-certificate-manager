"""Safe concise and redacted technical Inspector reports."""

from datetime import datetime, timezone

from rmqtt_tls_manager import __version__
from ..constants import APP_NAME
from ..models.inspection import InspectionResult
from ..security.redaction import redact_text
from ..security.secure_paths import atomic_write


class InspectionReportService:
    @staticmethod
    def export(result: InspectionResult, path, technical: bool = False) -> None:
        text = (
            InspectionReportService.technical(result)
            if technical
            else InspectionReportService.concise(result)
        )
        atomic_write(path, text, 0o644)

    @staticmethod
    def concise(result: InspectionResult) -> str:
        summary = result.summary
        lines = [
            f"{APP_NAME} — Concise Inspection Report",
            f"Application version: {__version__}",
            f"Generated: {datetime.now(timezone.utc).isoformat()}",
            f"Selected file type: {result.selected_file_type or result.selected_role.value}",
            f"Detected role: {result.detected_role_text}",
            f"Overall status: {result.overall_status.value}",
            "Scope: Standard X.509/PEM inspection; this report does not configure "
            "or certify a target platform's deployment settings.",
            "",
            f"Common Name: {summary.subject_common_name or 'Not present'}",
            f"Subject: {summary.subject}",
            f"Issuer: {summary.issuer}",
            f"Serial number: {summary.serial_number}",
            f"Valid from: {InspectionReportService.utc(summary.not_before)}",
            f"Valid until: {InspectionReportService.utc(summary.not_after)}",
            f"Remaining days: {summary.remaining_days}",
            f"Public key: {summary.public_key_algorithm} {summary.public_key_size or ''}".rstrip(),
            f"Signature algorithm: {summary.signature_algorithm}",
            f"Basic Constraints: {'CA:TRUE' if summary.is_ca else 'CA:FALSE'}; critical: {summary.basic_constraints_critical}",
            f"CA path length: {summary.path_length if summary.path_length is not None else 'Not specified'}",
            f"Key Usage: {', '.join(summary.key_usage) or 'Not present'}",
            f"Extended Key Usage: {', '.join(summary.extended_key_usage) or 'Not present'}",
            f"DNS SANs: {', '.join(summary.dns_sans) or 'None'}",
            f"IP SANs: {', '.join(summary.ip_sans) or 'None'}",
            f"Subject Key Identifier: {summary.subject_key_identifier or 'Not present'}",
            f"Authority Key Identifier: {summary.authority_key_identifier or 'Not present'}",
            f"SHA-256 fingerprint: {summary.sha256_fingerprint}",
            "",
            "TEST RESULTS",
        ]
        for test in result.tests:
            lines.append(f"{test.name}: {test.status.value} — {test.explanation}")
            if test.corrective_action:
                lines.append(f"  Corrective action: {test.corrective_action}")
        return redact_text("\n".join(lines) + "\n")

    @staticmethod
    def technical(result: InspectionResult) -> str:
        return InspectionReportService.concise(result) + "\nADVANCED OPENSSL DETAILS\n" + redact_text(result.advanced_details)

    @staticmethod
    def utc(value) -> str:
        return value.strftime("%Y-%m-%d %H:%M:%S UTC") if value else "Unavailable"
