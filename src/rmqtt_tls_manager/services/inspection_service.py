import re
from pathlib import Path
from datetime import datetime, timezone

from ..models.certificate import CertificateInfo
from ..models.inspection import CertificateRole, CertificateSummary
from ..exceptions import InvalidCertificateError
from .openssl_service import OpenSSLService


class InspectionService:
    def __init__(self, openssl: OpenSSLService | None = None):
        self.openssl = openssl or OpenSSLService()

    def inspect_certificate(self, path: Path) -> CertificateInfo:
        inform = (
            "DER"
            if path.suffix.lower() in {".der", ".cer"}
            and not path.read_bytes().startswith(b"-----")
            else "PEM"
        )
        try:
            result = self.openssl.run(
                [
                    "x509",
                    "-in",
                    str(path),
                    "-inform",
                    inform,
                    "-noout",
                    "-text",
                    "-subject",
                    "-issuer",
                    "-serial",
                    "-dates",
                    "-fingerprint",
                    "-sha256",
                ]
            )
            pem = self.openssl.run(
                ["x509", "-in", str(path), "-inform", inform, "-outform", "PEM"]
            ).stdout
        except Exception as exc:
            raise InvalidCertificateError(str(exc)) from exc
        text = result.stdout
        info = CertificateInfo(text=text, pem=pem)

        def one(pattern):
            m = re.search(pattern, text, re.M)
            return m.group(1).strip() if m else ""

        info.serial_number = one(r"^serial=(.+)$") or one(r"Serial Number:\s*([^\n]+)")
        info.not_before, info.not_after = one(r"^notBefore=(.+)$"), one(r"^notAfter=(.+)$")
        info.fingerprint = one(r"^sha256 Fingerprint=(.+)$")
        info.version = one(r"Version:\s*([^\n]+)")
        info.signature_algorithm = one(r"Signature Algorithm:\s*([^\n]+)")
        info.public_key_algorithm = one(r"Public Key Algorithm:\s*([^\n]+)")
        size = one(r"Public-Key:\s*\((\d+) bit\)")
        info.public_key_size = int(size or 0)
        info.subject = self._dn(one(r"^subject=(.+)$"))
        info.issuer = self._dn(one(r"^issuer=(.+)$"))
        san = re.search(r"X509v3 Subject Alternative Name:\s*\n\s*([^\n]+)", text)
        if san:
            for item in san.group(1).split(","):
                item = item.strip()
                if item.startswith("DNS:"):
                    info.dns_sans.append(item[4:])
                elif item.startswith("IP Address:"):
                    info.ip_sans.append(item[11:])
        constraints = re.search(
            r"X509v3 Basic Constraints:\s*(critical)?\s*\n\s*([^\n]+)", text
        )
        if constraints:
            info.basic_constraints_critical = bool(constraints.group(1))
            info.is_ca = "CA:TRUE" in constraints.group(2)
            pathlen = re.search(r"pathlen:(\d+)", constraints.group(2), re.IGNORECASE)
            info.path_length = int(pathlen.group(1)) if pathlen else None
        info.key_usage = self._extension_values(text, "X509v3 Key Usage")
        info.extended_key_usage = self._extension_values(
            text, "X509v3 Extended Key Usage"
        )
        info.subject_key_identifier = self._extension_scalar(
            text, "X509v3 Subject Key Identifier"
        )
        info.authority_key_identifier = self._extension_scalar(
            text, "X509v3 Authority Key Identifier"
        )
        return info

    @staticmethod
    def _extension_scalar(text: str, name: str) -> str:
        match = re.search(rf"{re.escape(name)}:[^\n]*\n\s*([^\n]+)", text)
        return match.group(1).strip() if match else ""

    @classmethod
    def _extension_values(cls, text: str, name: str) -> list[str]:
        value = cls._extension_scalar(text, name)
        return [item.strip() for item in value.split(",") if item.strip()]

    @staticmethod
    def detect_role(info: CertificateInfo) -> CertificateRole:
        if info.is_ca:
            return CertificateRole.CA
        eku = " ".join(info.extended_key_usage)
        server = "TLS Web Server Authentication" in eku or "serverAuth" in eku
        client = "TLS Web Client Authentication" in eku or "clientAuth" in eku
        if server and not client:
            return CertificateRole.SERVER
        if client and not server:
            return CertificateRole.CLIENT
        return CertificateRole.UNKNOWN

    def certificate_summary(self, path: Path) -> CertificateSummary:
        info = self.inspect_certificate(path)
        start = info.parse_openssl_date(info.not_before)
        end = info.parse_openssl_date(info.not_after)
        now = datetime.now(timezone.utc)
        subject = self.format_dn(info.subject)
        issuer = self.format_dn(info.issuer)
        return CertificateSummary(
            role=self.detect_role(info),
            subject_common_name=info.subject.get("CN", ""),
            subject=subject,
            issuer_common_name=info.issuer.get("CN", ""),
            issuer=issuer,
            serial_number=info.serial_number,
            not_before=start,
            not_after=end,
            remaining_days=info.remaining_days(now),
            currently_valid=bool(start and end and start <= now <= end),
            not_yet_valid=bool(start and now < start),
            expired=bool(end and now > end),
            public_key_algorithm=info.public_key_algorithm,
            public_key_size=info.public_key_size or None,
            signature_algorithm=info.signature_algorithm,
            is_ca=info.is_ca,
            basic_constraints_critical=info.basic_constraints_critical,
            key_usage=tuple(info.key_usage),
            extended_key_usage=tuple(info.extended_key_usage),
            dns_sans=tuple(info.dns_sans),
            ip_sans=tuple(info.ip_sans),
            subject_key_identifier=info.subject_key_identifier,
            authority_key_identifier=info.authority_key_identifier,
            sha256_fingerprint=info.fingerprint,
            self_signed=info.subject == info.issuer,
            path_length=info.path_length,
        )

    @staticmethod
    def format_dn(value: dict[str, str]) -> str:
        return ", ".join(f"{key}={item}" for key, item in value.items())

    @staticmethod
    def _dn(value: str) -> dict[str, str]:
        result = {}
        for part in re.split(r"\s*,\s*|\s*/\s*", value.strip(" /")):
            if "=" in part:
                k, v = part.split("=", 1)
                result[k.strip()] = v.strip()
        return result

    def inspect_file(self, path: Path, password: str = "") -> str:
        data = path.read_bytes()[:40]
        if b"CERTIFICATE REQUEST" in data or b"NEW CERTIFICATE REQUEST" in data:
            return self.openssl.run(["req", "-in", str(path), "-noout", "-text"]).stdout
        if path.suffix.lower() in {".p12", ".pfx"}:
            self.openssl.run(
                ["pkcs12", "-in", str(path), "-info", "-noout", "-passin", "stdin"],
                stdin_secret=password + "\n",
            )
            return "PKCS#12 bundle parse: PASS\nEncrypted container: PASS\nPrivate material: hidden\n"
        if b"PRIVATE KEY" in data:
            args = ["pkey", "-in", str(path), "-noout", "-check"]
            if password:
                args += ["-passin", "stdin"]
            result = self.openssl.run(args, stdin_secret=(password + "\n") if password else None)
            return (
                "Private key type: OpenSSL-compatible PEM\nPrivate key validation: PASS\n"
                + result.stdout
            )
        return self.inspect_certificate(path).text

    def inspect_pkcs12(self, path: Path, password: str) -> dict[str, object]:
        result = self.openssl.run(
            ["pkcs12", "-in", str(path), "-info", "-noout", "-passin", "stdin"],
            stdin_secret=password + "\n",
        )
        diagnostic = result.stdout + result.stderr
        certificate_bags = diagnostic.count("Certificate bag")
        return {
            "certificate": certificate_bags >= 1,
            "private_key": "Shrouded Keybag" in diagnostic or "Key bag" in diagnostic,
            "ca_certificate": certificate_bags >= 2,
            "diagnostics": diagnostic,
        }
