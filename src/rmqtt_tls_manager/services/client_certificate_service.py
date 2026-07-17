import os
import tempfile
from pathlib import Path
from .common import publish, validate_profile, record_success
from .generation import copy_public, write_config, write_manifest
from .inspection_service import InspectionService
from .openssl_service import OpenSSLService
from .permission_service import secure_private_key
from .validation_service import ValidationService
from .chain_service import ChainService
from ..models.operation_result import OperationResult
from ..security.temporary_files import SecureTemporaryDirectory
from ..security.serial_numbers import generate_serial_number, openssl_serial
from ..security.pem import normalise_pem_file
from ..security.secure_paths import profile_directory_slug


class ClientCertificateService:
    def __init__(self, openssl=None):
        self.openssl = openssl or OpenSSLService()
        self.inspector = InspectionService(self.openssl)
        self.validator = ValidationService(self.openssl)

    def create(
        self,
        profile,
        ca_passphrase: str,
        key_passphrase: str = "",
        pkcs12_password: str = "",
        overwrite=False,
    ) -> OperationResult:
        validate_profile(profile)
        if not profile.client_id.strip():
            raise ValueError("MQTT client identifier is required")
        if profile.encrypt_key and len(key_passphrase) < 8:
            raise ValueError("Private-key passphrase must contain at least 8 characters")
        if profile.generate_pkcs12 and not pkcs12_password:
            raise ValueError("PKCS#12 export passphrase is required")
        with SecureTemporaryDirectory() as tmp:
            key, csr, cert, cfg = (
                tmp / "client.key",
                tmp / "client.csr",
                tmp / "client.crt",
                tmp / "client-ext.cnf",
            )
            args = [
                "genpkey",
                "-algorithm",
                "RSA",
                "-pkeyopt",
                f"rsa_keygen_bits:{profile.key_size}",
            ]
            if profile.encrypt_key:
                args += ["-aes-256-cbc", "-pass", "stdin"]
            self.openssl.run(
                [*args, "-out", str(key)],
                stdin_secret=(key_passphrase + "\n") if profile.encrypt_key else None,
            )
            req = (
                ["req", "-new", "-key", str(key)]
                + (["-passin", "stdin"] if profile.encrypt_key else [])
                + ["-subj", self.openssl.subject_arg(profile.subject), "-out", str(csr)]
            )
            self.openssl.run(
                req, stdin_secret=(key_passphrase + "\n") if profile.encrypt_key else None
            )
            write_config(
                cfg,
                "client_ext",
                [
                    "basicConstraints = critical, CA:FALSE",
                    "keyUsage = critical, digitalSignature, keyEncipherment",
                    "extendedKeyUsage = clientAuth",
                    "subjectKeyIdentifier = hash",
                    "authorityKeyIdentifier = keyid,issuer",
                ],
            )
            self.openssl.run(
                [
                    "x509",
                    "-req",
                    "-in",
                    str(csr),
                    "-CA",
                    str(profile.ca_certificate),
                    "-CAkey",
                    str(profile.ca_private_key),
                    "-passin",
                    "stdin",
                    "-set_serial",
                    openssl_serial(generate_serial_number()),
                    "-days",
                    str(profile.validity_days),
                    "-sha256",
                    "-extfile",
                    str(cfg),
                    "-extensions",
                    "client_ext",
                    "-out",
                    str(cert),
                ],
                stdin_secret=ca_passphrase + "\n",
            )
            cfg.unlink()
            secure_private_key(key)
            os.chmod(cert, 0o644)
            os.chmod(csr, 0o644)
            copy_public(profile.ca_certificate, tmp / "ca.crt")
            normalise_pem_file(key, 0o600)
            normalise_pem_file(cert, 0o644)
            normalise_pem_file(csr, 0o644)
            normalise_pem_file(tmp / "ca.crt", 0o644)
            root_info = None
            if profile.issuing_ca_type == "intermediate":
                if not profile.root_ca_certificate:
                    raise ValueError("Root CA certificate is required for Intermediate CA signing")
                copy_public(profile.root_ca_certificate, tmp / "root-ca.crt")
                normalise_pem_file(tmp / "root-ca.crt", 0o644)
                ChainService(self.inspector).write_chain(
                    tmp / "ca-chain.crt", [tmp / "ca.crt", tmp / "root-ca.crt"]
                )
                valid, detail = self.validator.verify_chain(
                    cert, tmp / "root-ca.crt", tmp / "ca.crt", purpose="sslclient"
                )
                if not valid:
                    raise ValueError(f"Generated client chain validation failed: {detail.strip()}")
                root_info = self.inspector.inspect_certificate(tmp / "root-ca.crt")
            self.validator.certificate_matches_key(cert, key, key_passphrase)
            self.validator.validate_purpose(cert, "client")
            if profile.generate_pkcs12:
                p12args = [
                    "pkcs12",
                    "-export",
                    "-in",
                    str(cert),
                    "-inkey",
                    str(key),
                    "-certfile",
                    str(tmp / ("ca-chain.crt" if root_info else "ca.crt")),
                    "-out",
                    str(tmp / "client.p12"),
                    "-passout",
                    "stdin",
                ]
                # Separate key and export passwords cannot both safely use stdin; use a protected temporary descriptor URI.
                secret_path = None
                try:
                    if profile.encrypt_key:
                        fd, raw_path = tempfile.mkstemp(prefix="secret-", dir=tmp)
                        secret_path = Path(raw_path)
                        with os.fdopen(fd, "w") as handle:
                            handle.write(key_passphrase + "\n")
                        os.chmod(secret_path, 0o600)
                        p12args += ["-passin", f"file:{secret_path}"]
                    self.openssl.run(p12args, stdin_secret=pkcs12_password + "\n")
                finally:
                    if secret_path:
                        secret_path.unlink(missing_ok=True)
                os.chmod(tmp / "client.p12", 0o600)
                if not (tmp / "client.p12").is_file() or not (tmp / "client.p12").stat().st_size:
                    raise RuntimeError("OpenSSL did not create the requested PKCS#12 bundle")
                self.inspector.inspect_file(tmp / "client.p12", pkcs12_password)
            profile_name = profile.subject.common_name.strip()
            write_manifest(
                tmp,
                "client",
                profile_name,
                cert,
                profile.key_size,
                {
                    "ca_certificate": "ca.crt",
                    "certificate": "client.crt",
                    "private_key": "client.key",
                    "csr": "client.csr",
                    "root_ca_certificate": "root-ca.crt" if root_info else None,
                    "ca_chain": "ca-chain.crt" if root_info else None,
                    **({"pkcs12": "client.p12"} if profile.generate_pkcs12 else {}),
                },
                self.inspector,
                metadata={
                    "common_name": profile_name,
                    "directory_name": profile_directory_slug(profile_name),
                    "policy_preset": "commercial_default",
                    "policy": "commercial_default",
                    "validity_days": profile.validity_days,
                    "issuing_ca_type": profile.issuing_ca_type,
                    "issuing_ca_subject": self.inspector.inspect_certificate(tmp / "ca.crt").subject,
                    "root_ca_subject": root_info.subject if root_info else {},
                    "certificate_chain": ["client.crt", "ca.crt", "root-ca.crt"] if root_info else ["client.crt"],
                    "chain_files": ["ca-chain.crt"] if root_info else [],
                },
            )
            info = self.inspector.inspect_certificate(cert)
            publish(tmp, profile.output_dir, overwrite)
        generated_files = ["ca.crt", "client.crt", "client.key", "client.csr", "manifest.json"]
        if root_info:
            generated_files[1:1] = ["root-ca.crt", "ca-chain.crt"]
        if profile.generate_pkcs12:
            generated_files.insert(4, "client.p12")
        record_success(
            "client", profile_name, profile.output_dir, info, generated_files=generated_files
        )
        message = "Client certificate created"
        if profile.issuing_ca_type == "root":
            message += " (warning: signed directly by Root CA)"
        return OperationResult(True, message, profile.output_dir)
