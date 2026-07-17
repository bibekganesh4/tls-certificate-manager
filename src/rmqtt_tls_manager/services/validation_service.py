import hashlib
from pathlib import Path
from ..exceptions import (
    CertificateKeyMismatchError,
    CSRKeyMismatchError,
    InvalidCertificatePurposeError,
)
from .openssl_service import OpenSSLService
from .chain_service import certificate_blocks
from .inspection_service import InspectionService
from ..security.secure_paths import atomic_write
from ..security.temporary_files import SecureTemporaryDirectory


class ValidationService:
    def __init__(self, openssl: OpenSSLService | None = None):
        self.openssl = openssl or OpenSSLService()

    def verify_chain(
        self,
        certificate: Path,
        ca: Path,
        intermediates: Path | None = None,
        purpose: str | None = None,
    ) -> tuple[bool, str]:
        args = ["verify", "-CAfile", str(ca)]
        if intermediates:
            args += ["-untrusted", str(intermediates)]
        if purpose:
            args += ["-purpose", purpose]
        result = self.openssl.run([*args, str(certificate)], check=False)
        return result.returncode == 0, result.stdout + result.stderr

    def _intermediate_bundle(
        self,
        issuing_ca: Path,
        chain: Path | None,
        output: Path,
    ) -> tuple[bool, str]:
        """Write CA:TRUE, non-self-signed certificates only to *output*."""
        inspector = InspectionService(self.openssl)
        blocks = certificate_blocks(issuing_ca)
        if chain:
            blocks.extend(certificate_blocks(chain))
        unique: list[bytes] = []
        seen: set[bytes] = set()
        with SecureTemporaryDirectory() as work:
            for index, block in enumerate(blocks):
                if block in seen:
                    continue
                seen.add(block)
                candidate = work / f"candidate-{index}.crt"
                atomic_write(candidate, block, 0o600)
                summary = inspector.certificate_summary(candidate)
                if not summary.is_ca:
                    return False, "Untrusted chain contains a non-CA certificate."
                if not summary.self_signed:
                    unique.append(block)
        if not unique:
            return False, "No Intermediate CA certificate was selected."
        atomic_write(output, b"".join(unique), 0o600)
        return True, ""

    def verify_leaf_hierarchy(
        self,
        certificate: Path,
        issuing_ca: Path,
        root_ca: Path | None,
        chain: Path | None = None,
        purpose: str | None = None,
    ) -> tuple[bool, str]:
        """Verify a direct-Root or Root/Intermediate leaf hierarchy safely."""
        inspector = InspectionService(self.openssl)
        issuer = inspector.certificate_summary(issuing_ca)
        if not issuer.is_ca:
            return False, "Selected issuing certificate is not a Certificate Authority."
        if issuer.self_signed:
            trust_anchor = root_ca or issuing_ca
            root = inspector.certificate_summary(trust_anchor)
            if not root.is_ca or not root.self_signed:
                return False, "Selected Root CA is not a self-signed CA certificate."
            return self.verify_chain(certificate, trust_anchor, purpose=purpose)
        if root_ca is None:
            return False, "Root CA certificate not selected."
        root = inspector.certificate_summary(root_ca)
        if not root.is_ca or not root.self_signed:
            return False, "Selected Root CA is not a self-signed CA certificate."
        with SecureTemporaryDirectory() as work:
            untrusted = work / "untrusted-intermediates.crt"
            valid_bundle, detail = self._intermediate_bundle(issuing_ca, chain, untrusted)
            if not valid_bundle:
                return False, detail
            return self.verify_chain(certificate, root_ca, untrusted, purpose)

    def verify_issuing_ca(
        self,
        issuing_ca: Path,
        root_ca: Path,
        chain: Path | None = None,
    ) -> tuple[bool, str]:
        """Verify the nearest issuing CA, allowing higher intermediates."""
        inspector = InspectionService(self.openssl)
        root = inspector.certificate_summary(root_ca)
        issuer = inspector.certificate_summary(issuing_ca)
        if not root.is_ca or not root.self_signed:
            return False, "Selected Root CA is not a self-signed CA certificate."
        if not issuer.is_ca or issuer.self_signed:
            return False, "Selected issuing certificate is not an Intermediate CA."
        if not chain:
            return self.verify_chain(issuing_ca, root_ca)
        issuing_block = certificate_blocks(issuing_ca)[0]
        higher: list[bytes] = []
        with SecureTemporaryDirectory() as work:
            for index, block in enumerate(certificate_blocks(chain)):
                if block == issuing_block:
                    continue
                candidate = work / f"higher-{index}.crt"
                atomic_write(candidate, block, 0o600)
                summary = inspector.certificate_summary(candidate)
                if summary.is_ca and not summary.self_signed:
                    higher.append(block)
            if not higher:
                return self.verify_chain(issuing_ca, root_ca)
            untrusted = work / "higher-intermediates.crt"
            atomic_write(untrusted, b"".join(higher), 0o600)
            return self.verify_chain(issuing_ca, root_ca, untrusted)

    def _digest(self, args: list[str], password: str = "") -> str:
        result = self.openssl.run(args, stdin_secret=(password + "\n") if password else None)
        return hashlib.sha256(result.stdout.encode()).hexdigest()

    def certificate_matches_key(self, cert: Path, key: Path, password: str = "") -> bool:
        cert_hash = self._digest(["x509", "-in", str(cert), "-pubkey", "-noout"])
        args = ["pkey", "-in", str(key), "-pubout"] + (["-passin", "stdin"] if password else [])
        if cert_hash != self._digest(args, password):
            raise CertificateKeyMismatchError("Certificate and private key do not match")
        return True

    def csr_matches_key(self, csr: Path, key: Path, password: str = "") -> bool:
        csr_hash = self._digest(["req", "-in", str(csr), "-pubkey", "-noout"])
        args = ["pkey", "-in", str(key), "-pubout"] + (["-passin", "stdin"] if password else [])
        if csr_hash != self._digest(args, password):
            raise CSRKeyMismatchError("CSR and private key do not match")
        return True

    def validate_purpose(self, cert: Path, purpose: str) -> bool:
        text = self.openssl.run(["x509", "-in", str(cert), "-noout", "-text"]).stdout
        expected = {
            "ca": "CA:TRUE",
            "server": "TLS Web Server Authentication",
            "client": "TLS Web Client Authentication",
        }[purpose]
        if expected not in text or (purpose != "ca" and "CA:TRUE" in text):
            raise InvalidCertificatePurposeError(f"Certificate is not valid for {purpose}")
        if purpose == "server" and "Subject Alternative Name" not in text:
            raise InvalidCertificatePurposeError("Server certificate has no SAN")
        return True
