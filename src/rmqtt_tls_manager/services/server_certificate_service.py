import os
from .common import publish, validate_profile, record_success
from .generation import copy_public, write_config, write_manifest
from .input_validation import validate_dns, validate_ip
from .inspection_service import InspectionService
from .openssl_service import OpenSSLService
from .permission_service import secure_private_key
from .validation_service import ValidationService
from .chain_service import ChainService
from ..models.operation_result import OperationResult
from ..exceptions import InvalidCertificatePurposeError
from ..security.temporary_files import SecureTemporaryDirectory
from ..security.serial_numbers import generate_serial_number, openssl_serial
from ..security.pem import normalise_pem_file
from ..security.secure_paths import profile_directory_slug


class ServerCertificateService:
    def __init__(self, openssl=None):
        self.openssl = openssl or OpenSSLService()
        self.inspector = InspectionService(self.openssl)
        self.validator = ValidationService(self.openssl)

    def create(self, profile, ca_passphrase: str, overwrite=False) -> OperationResult:
        validate_profile(profile)
        dns_sans = []
        seen_dns = set()
        for raw_value in profile.dns_sans:
            value = raw_value.strip()
            if value and value.casefold() not in seen_dns:
                dns_sans.append(value)
                seen_dns.add(value.casefold())
        ip_sans = list(dict.fromkeys(value.strip() for value in profile.ip_sans if value.strip()))
        if not dns_sans and not ip_sans:
            raise ValueError("At least one SAN is required")
        if not all(validate_dns(x) for x in dns_sans):
            raise ValueError("Invalid DNS SAN")
        if not all(validate_ip(x) for x in ip_sans):
            raise ValueError("Invalid IP SAN")
        with SecureTemporaryDirectory() as tmp:
            key, csr, cert, cfg = (
                tmp / "server.key",
                tmp / "server.csr",
                tmp / "server.crt",
                tmp / "server-ext.cnf",
            )
            self.openssl.run(
                [
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-pkeyopt",
                    f"rsa_keygen_bits:{profile.key_size}",
                    "-out",
                    str(key),
                ]
            )
            self.openssl.run(
                [
                    "req",
                    "-new",
                    "-key",
                    str(key),
                    "-subj",
                    self.openssl.subject_arg(profile.subject),
                    "-out",
                    str(csr),
                ]
            )
            sans = [
                *(f"DNS.{i} = {v}" for i, v in enumerate(dns_sans, 1)),
                *(f"IP.{i} = {v}" for i, v in enumerate(ip_sans, 1)),
            ]
            write_config(
                cfg,
                "server_ext",
                [
                    "basicConstraints = critical, CA:FALSE",
                    "keyUsage = critical, digitalSignature, keyEncipherment",
                    "extendedKeyUsage = serverAuth",
                    "subjectKeyIdentifier = hash",
                    "authorityKeyIdentifier = keyid,issuer",
                    "subjectAltName = @alt_names",
                    "",
                    "[alt_names]",
                    *sans,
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
                    "server_ext",
                    "-out",
                    str(cert),
                ],
                stdin_secret=ca_passphrase + "\n",
            )
            cfg.unlink()
            secure_private_key(key)
            os.chmod(cert, 0o644)
            os.chmod(csr, 0o644)
            normalise_pem_file(key, 0o600)
            normalise_pem_file(cert, 0o644)
            normalise_pem_file(csr, 0o644)
            copy_public(profile.ca_certificate, tmp / "ca.crt")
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
                ChainService(self.inspector).write_chain(
                    tmp / "server-fullchain.crt", [cert, tmp / "ca.crt"]
                )
                valid, detail = self.validator.verify_chain(
                    cert, tmp / "root-ca.crt", tmp / "ca.crt", purpose="sslserver"
                )
                root_info = self.inspector.inspect_certificate(tmp / "root-ca.crt")
            else:
                valid, detail = self.validator.verify_chain(cert, tmp / "ca.crt", purpose="sslserver")
            if not valid:
                raise InvalidCertificatePurposeError(
                    f"Generated server chain validation failed: {detail}"
                )
            self.validator.certificate_matches_key(cert, key)
            self.validator.validate_purpose(cert, "server")
            profile_name = profile.subject.common_name.strip()
            write_manifest(
                tmp,
                "server",
                profile_name,
                cert,
                profile.key_size,
                {
                    "ca_certificate": "ca.crt",
                    "certificate": "server.crt",
                    "private_key": "server.key",
                    "csr": "server.csr",
                    "root_ca_certificate": "root-ca.crt" if root_info else None,
                    "ca_chain": "ca-chain.crt" if root_info else None,
                    "full_chain": "server-fullchain.crt" if root_info else None,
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
                    "certificate_chain": ["server.crt", "ca.crt"] if root_info else ["server.crt"],
                    "chain_files": ["ca-chain.crt", "server-fullchain.crt"] if root_info else [],
                },
            )
            info = self.inspector.inspect_certificate(cert)
            publish(tmp, profile.output_dir, overwrite)
        record_success("server", profile_name, profile.output_dir, info)
        return OperationResult(
            True,
            "Server certificate created" + (" (warning: signed directly by Root CA)" if profile.issuing_ca_type == "root" else ""),
            profile.output_dir,
            {
                "certificate": profile.output_dir / "server.crt",
                "private_key": profile.output_dir / "server.key",
            },
        )
