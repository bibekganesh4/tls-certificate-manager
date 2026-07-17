import os
import shutil
from pathlib import Path
from .common import publish, validate_profile, record_success
from .generation import write_config, write_manifest
from .inspection_service import InspectionService
from .openssl_service import OpenSSLService
from .permission_service import secure_private_key, is_private
from .validation_service import ValidationService
from .chain_service import ChainService, certificate_blocks
from ..models.operation_result import OperationResult
from ..security.temporary_files import SecureTemporaryDirectory
from ..security.serial_numbers import generate_serial_number, openssl_serial
from ..security.pem import normalise_pem_file, validate_certificate_pem, validate_private_key_pem
from ..models.profiles import INTERMEDIATE_CA, ROOT_CA
from ..security.secure_paths import profile_directory_slug


class CAService:
    def __init__(self, openssl=None):
        self.openssl = openssl or OpenSSLService()
        self.inspector = InspectionService(self.openssl)
        self.validator = ValidationService(self.openssl)

    def create(self, profile, passphrase: str, overwrite: bool = False) -> OperationResult:
        if profile.ca_type == INTERMEDIATE_CA:
            raise ValueError("Use create_intermediate with both Root and Intermediate passphrases")
        validate_profile(profile)
        if len(passphrase) < 8:
            raise ValueError("CA passphrase must contain at least 8 characters")
        with SecureTemporaryDirectory() as tmp:
            key, cert, cfg = tmp / "root-ca.key", tmp / "root-ca.crt", tmp / "ca-ext.cnf"
            self.openssl.run(
                [
                    "genpkey",
                    "-algorithm",
                    "RSA",
                    "-aes-256-cbc",
                    "-pkeyopt",
                    f"rsa_keygen_bits:{profile.key_size}",
                    "-pass",
                    "stdin",
                    "-out",
                    str(key),
                ],
                stdin_secret=passphrase + "\n",
            )
            write_config(
                cfg,
                "v3_ca",
                [
                    "basicConstraints = critical, CA:TRUE, pathlen:1",
                    "keyUsage = critical, keyCertSign, cRLSign",
                    "subjectKeyIdentifier = hash",
                    "authorityKeyIdentifier = keyid:always,issuer",
                ],
            )
            self.openssl.run(
                [
                    "req",
                    "-new",
                    "-x509",
                    "-key",
                    str(key),
                    "-passin",
                    "stdin",
                    "-sha256",
                    "-days",
                    str(profile.validity_days),
                    "-set_serial",
                    openssl_serial(generate_serial_number()),
                    "-subj",
                    self.openssl.subject_arg(profile.subject),
                    "-extensions",
                    "v3_ca",
                    "-config",
                    str(cfg),
                    "-out",
                    str(cert),
                ],
                stdin_secret=passphrase + "\n",
            )
            normalise_pem_file(key, 0o600)
            normalise_pem_file(cert, 0o644)
            secure_private_key(key)
            os.chmod(cert, 0o644)
            cfg.unlink()
            self.validator.certificate_matches_key(cert, key, passphrase)
            self.validator.validate_purpose(cert, "ca")
            profile_name = profile.subject.common_name.strip()
            write_manifest(
                tmp,
                "certificate_authority",
                profile_name,
                cert,
                profile.key_size,
                {
                    "ca_certificate": "root-ca.crt",
                    "private_key": "root-ca.key",
                },
                self.inspector,
                metadata={
                    "ca_type": ROOT_CA,
                    "common_name": profile_name,
                    "directory_name": profile_directory_slug(profile_name),
                    "path_length": 1,
                    "policy_preset": "commercial_default",
                    "policy": "commercial_default",
                    "validity_days": profile.validity_days,
                    "certificate_chain": ["root-ca.crt"],
                    "issuer_common_name": profile.subject.common_name,
                    "certificate_file": "root-ca.crt",
                    "private_key_file": "root-ca.key",
                },
            )
            info = self.inspector.inspect_certificate(cert)
            publish(tmp, profile.output_dir, overwrite)
        record_success("ca", profile_name, profile.output_dir, info)
        return OperationResult(
            True,
            "Certificate Authority created",
            profile.output_dir,
            {
                "certificate": profile.output_dir / "root-ca.crt",
                "private_key": profile.output_dir / "root-ca.key",
            },
        )

    def create_intermediate(
        self,
        profile,
        root_passphrase: str,
        intermediate_passphrase: str,
        overwrite: bool = False,
    ) -> OperationResult:
        validate_profile(profile)
        if profile.ca_type != INTERMEDIATE_CA:
            raise ValueError("Profile must be an Intermediate CA")
        if len(intermediate_passphrase) < 8:
            raise ValueError("Intermediate CA passphrase must contain at least 8 characters")
        root_cert = profile.signing_ca_certificate
        root_key = profile.signing_ca_private_key
        if not root_cert or not root_key:
            raise ValueError("Signing Root CA certificate and private key are required")
        root_info = self._validate_parent_root(root_cert, root_key, root_passphrase)
        with SecureTemporaryDirectory() as tmp:
            key = tmp / "intermediate-ca.key"
            csr = tmp / "intermediate-ca.csr"
            cert = tmp / "intermediate-ca.crt"
            cfg = tmp / "intermediate-ext.cnf"
            self.openssl.run(
                ["genpkey", "-algorithm", "RSA", "-aes-256-cbc", "-pkeyopt", f"rsa_keygen_bits:{profile.key_size}", "-pass", "stdin", "-out", str(key)],
                stdin_secret=intermediate_passphrase + "\n",
            )
            self.openssl.run(
                ["req", "-new", "-key", str(key), "-passin", "stdin", "-subj", self.openssl.subject_arg(profile.subject), "-out", str(csr)],
                stdin_secret=intermediate_passphrase + "\n",
            )
            write_config(cfg, "v3_intermediate_ca", [
                "basicConstraints = critical, CA:TRUE, pathlen:0",
                "keyUsage = critical, keyCertSign, cRLSign",
                "subjectKeyIdentifier = hash",
                "authorityKeyIdentifier = keyid:always,issuer",
            ])
            self.openssl.run(
                ["x509", "-req", "-in", str(csr), "-CA", str(root_cert), "-CAkey", str(root_key), "-passin", "stdin", "-set_serial", openssl_serial(generate_serial_number()), "-days", str(profile.validity_days), "-sha256", "-extfile", str(cfg), "-extensions", "v3_intermediate_ca", "-out", str(cert)],
                stdin_secret=root_passphrase + "\n",
            )
            cfg.unlink()
            for path, mode in ((key, 0o600), (csr, 0o644), (cert, 0o644)):
                normalise_pem_file(path, mode)
            secure_private_key(key)
            shutil.copyfile(root_cert, tmp / "root-ca.crt")
            normalise_pem_file(tmp / "root-ca.crt", 0o644)
            ChainService(self.inspector).write_chain(tmp / "ca-chain.crt", [cert, tmp / "root-ca.crt"])
            valid, detail = self.validator.verify_chain(cert, tmp / "root-ca.crt")
            if not valid:
                raise ValueError(f"Intermediate CA verification failed: {detail.strip()}")
            self.validator.certificate_matches_key(cert, key, intermediate_passphrase)
            self.validator.csr_matches_key(csr, key, intermediate_passphrase)
            self.validator.validate_purpose(cert, "ca")
            if not ChainService(self.inspector).validate_order(tmp / "ca-chain.crt"):
                raise ValueError("Intermediate CA chain order is invalid")
            info = self.inspector.inspect_certificate(cert)
            root_info = self.inspector.inspect_certificate(tmp / "root-ca.crt")
            if info.issuer != root_info.subject:
                raise ValueError("Intermediate issuer does not match Root CA subject")
            if info.subject == info.issuer:
                raise ValueError("Intermediate CA must not be self-signed")
            if not info.basic_constraints_critical or not info.is_ca or info.path_length != 0:
                raise ValueError("Intermediate CA requires critical CA:TRUE, pathlen:0")
            usage = " ".join(info.key_usage)
            if "Certificate Sign" not in usage or "CRL Sign" not in usage:
                raise ValueError("Intermediate CA is missing keyCertSign or cRLSign")
            if not self._identifiers_correspond(info.authority_key_identifier, root_info.subject_key_identifier):
                raise ValueError("Intermediate AKI does not correspond to Root CA SKI")
            if len(certificate_blocks(tmp / "ca-chain.crt")) != 2:
                raise ValueError("CA chain must contain exactly Intermediate and Root certificates")
            intermediate_end = info.parse_openssl_date(info.not_after)
            root_end = root_info.parse_openssl_date(root_info.not_after)
            if not intermediate_end or not root_end or intermediate_end > root_end:
                raise ValueError("Intermediate CA validity must not exceed Root CA validity")
            if not is_private(key):
                raise ValueError("Intermediate private key permissions must be 0600")
            for public in (cert, csr, tmp / "root-ca.crt", tmp / "ca-chain.crt"):
                os.chmod(public, 0o644)
            profile_name = profile.subject.common_name.strip()
            write_manifest(
                tmp, "certificate_authority", profile_name, cert, profile.key_size,
                {"ca_certificate": "intermediate-ca.crt", "private_key": "intermediate-ca.key", "csr": "intermediate-ca.csr", "root_ca_certificate": "root-ca.crt", "ca_chain": "ca-chain.crt"},
                self.inspector,
                metadata={"ca_type": INTERMEDIATE_CA, "common_name": profile_name, "directory_name": profile_directory_slug(profile_name), "parent_ca_profile": profile.parent_ca_profile, "path_length": 0, "certificate_chain": ["intermediate-ca.crt", "root-ca.crt"], "policy_preset": "commercial_default", "policy": "commercial_default", "validity_days": profile.validity_days, "issuer_common_name": root_info.subject.get("CN", ""), "root_ca_subject": root_info.subject, "chain_files": ["ca-chain.crt"], "certificate_file": "intermediate-ca.crt", "private_key_file": "intermediate-ca.key", "csr_file": "intermediate-ca.csr", "root_certificate_file": "root-ca.crt", "chain_file": "ca-chain.crt"},
            )
            publish(tmp, profile.output_dir, overwrite)
        record_success("intermediate_ca", profile_name, profile.output_dir, info)
        return OperationResult(True, "Intermediate Certificate Authority created", profile.output_dir, {"certificate": profile.output_dir / "intermediate-ca.crt", "private_key": profile.output_dir / "intermediate-ca.key", "csr": profile.output_dir / "intermediate-ca.csr", "root_certificate": profile.output_dir / "root-ca.crt", "chain": profile.output_dir / "ca-chain.crt", "manifest": profile.output_dir / "manifest.json"})

    def _validate_parent_root(self, certificate: Path, private_key: Path, passphrase: str):
        validate_certificate_pem(certificate)
        validate_private_key_pem(private_key)
        info = self.inspector.inspect_certificate(certificate)
        self.validator.validate_purpose(certificate, "ca")
        if info.subject != info.issuer:
            raise ValueError("Parent CA must be a self-signed Root CA")
        valid, detail = self.validator.verify_chain(certificate, certificate)
        if not valid:
            raise ValueError(f"Root CA self-signature verification failed: {detail.strip()}")
        if not info.basic_constraints_critical or not info.is_ca:
            raise ValueError("Root CA requires critical CA:TRUE Basic Constraints")
        if info.path_length is not None and info.path_length < 1:
            raise ValueError("Root CA path length does not permit an Intermediate CA")
        usage = " ".join(info.key_usage)
        if "Certificate Sign" not in usage or "CRL Sign" not in usage:
            raise ValueError("Root CA is missing keyCertSign or cRLSign")
        if self.openssl.run(["x509", "-in", str(certificate), "-noout", "-checkend", "0"], check=False).returncode:
            raise ValueError("Root CA is expired or not currently valid")
        self.validator.certificate_matches_key(certificate, private_key, passphrase)
        return info

    @staticmethod
    def _identifiers_correspond(authority_key_identifier: str, subject_key_identifier: str) -> bool:
        def normalise(value: str) -> str:
            return "".join(
                character for character in value.upper() if character in "0123456789ABCDEF"
            )

        aki = normalise(authority_key_identifier.removeprefix("keyid:"))
        ski = normalise(subject_key_identifier)
        return bool(aki and ski and (aki == ski or aki.endswith(ski)))

    def validate_import(
        self, cert: Path, key: Path, passphrase: str, chain: Path | None = None
    ) -> None:
        validate_certificate_pem(cert)
        validate_private_key_pem(key)
        self.inspector.inspect_certificate(cert)
        self.validator.validate_purpose(cert, "ca")
        self.validator.certificate_matches_key(cert, key, passphrase)
        if self.openssl.run(
            ["x509", "-in", str(cert), "-noout", "-checkend", "0"], check=False
        ).returncode:
            raise ValueError("CA certificate is expired")
        if chain and not self.validator.verify_chain(cert, chain)[0]:
            raise ValueError("CA chain is invalid")

    def import_ca(
        self,
        cert: Path,
        key: Path,
        output: Path,
        passphrase: str,
        chain: Path | None = None,
        overwrite=False,
    ) -> OperationResult:
        self.validate_import(cert, key, passphrase, chain)
        with SecureTemporaryDirectory() as tmp:
            shutil.copyfile(cert, tmp / "ca.crt")
            shutil.copyfile(key, tmp / "ca.key")
            normalise_pem_file(tmp / "ca.crt", 0o644)
            normalise_pem_file(tmp / "ca.key", 0o600)
            os.chmod(tmp / "ca.crt", 0o644)
            secure_private_key(tmp / "ca.key")
            if chain:
                shutil.copyfile(chain, tmp / "ca-chain.crt")
                os.chmod(tmp / "ca-chain.crt", 0o644)
            staged_info = self.inspector.inspect_certificate(tmp / "ca.crt")
            files = {
                "ca_certificate": "ca.crt",
                "private_key": "ca.key",
                "ca_chain": "ca-chain.crt" if chain else None,
            }
            write_manifest(
                tmp,
                "ca",
                output.name,
                tmp / "ca.crt",
                staged_info.public_key_size,
                files,
                self.inspector,
                metadata={
                    "ca_type": ROOT_CA if staged_info.subject == staged_info.issuer else INTERMEDIATE_CA,
                    "path_length": staged_info.path_length,
                    "policy_preset": "custom",
                    "issuer_common_name": staged_info.issuer.get("CN", ""),
                    "certificate_chain": ["ca.crt"] + (["ca-chain.crt"] if chain else []),
                    "chain_files": ["ca-chain.crt"] if chain else [],
                },
            )
            publish(tmp, output, overwrite)
        info = self.inspector.inspect_certificate(output / "ca.crt")
        record_success("ca", output.name, output, info)
        result_files = {
            "certificate": output / "ca.crt",
            "private_key": output / "ca.key",
            "manifest": output / "manifest.json",
        }
        if chain:
            result_files["chain"] = output / "ca-chain.crt"
        return OperationResult(
            True,
            "Existing Certificate Authority validated and added to the library",
            output,
            result_files,
        )
