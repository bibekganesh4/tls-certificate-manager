"""Validation and manual-export workflow for the RMQTT Admin Dashboard TLS Pane."""

from dataclasses import dataclass, field
from datetime import datetime, timezone
import os
import json
from pathlib import Path
import shutil
import zipfile

from ..constants import LISTENER_TARGETS
from ..exceptions import ExportBundleError
from ..models.manifest import Manifest
from ..security.pem import validate_certificate_pem, validate_private_key_pem
from ..security.secure_paths import atomic_write, safe_name, validate_output_path
from ..security.temporary_files import SecureTemporaryDirectory
from .common import timestamp
from .history_service import HistoryEntry, HistoryService
from .inspection_service import InspectionService
from .openssl_service import OpenSSLService
from .permission_service import is_private
from .validation_service import ValidationService
from .chain_service import ChainService

REQUIRED_FILES = ("ca.crt", "server.crt", "server.key")
FORBIDDEN_NAMES = {"ca.key", "root-ca.key", "intermediate-ca.key", "key-pass", "history.json", "application.log"}


@dataclass
class RMQTTReadiness:
    ready: bool
    checks: dict[str, bool]
    reasons: list[str] = field(default_factory=list)
    guidance: list[str] = field(default_factory=list)
    server_info: object | None = None
    ca_info: object | None = None
    root_ca_info: object | None = None
    files: list[str] = field(default_factory=list)
    hierarchy_type: str = "unknown"
    hierarchy_text: str = "Not detected"
    profile_name: str = "server"
    upload_mapping: dict[str, str] = field(default_factory=dict)

    @property
    def headline(self) -> str:
        return "Ready for RMQTT TLS Pane" if self.ready else "Not ready for RMQTT TLS Pane"

    @staticmethod
    def check_labels() -> dict[str, str]:
        return {
            "certificate_parsed": "Certificate parse",
            "private_key_parsed": "Private-key parse",
            "certificate_key_match": "Certificate/key match",
            "issuing_ca_verification": "Issuing CA verification",
            "complete_chain_valid": "Complete chain verification to Root CA",
            "ca_chain_order_valid": "CA-chain order",
            "server_fullchain_order_valid": "Server-fullchain order",
            "purpose_valid": "Server purpose",
            "san_present": "SAN requirement",
            "currently_valid": "Validity",
            "pem_valid": "PEM encoding",
            "permissions_valid": "Private-key permissions",
        }

    def pass_fail_text(self) -> str:
        lines = [
            f"{label}: {'PASS' if self.checks.get(key, False) else 'FAIL'}"
            for key, label in self.check_labels().items()
        ]
        lines.append(f"RMQTT TLS Pane readiness: {'PASS' if self.ready else 'FAIL'}")
        return "\n".join(lines)

    def structured_text(self) -> str:
        labels = self.check_labels()
        lines = [
            f"{labels.get(key, key)}: {'PASS' if value else 'FAIL'}"
            for key, value in self.checks.items()
            if key in labels
        ]
        lines.append(f"Overall: {'READY' if self.ready else 'NOT READY'}")
        lines.extend(["", f"Detected hierarchy: {self.hierarchy_text}"])
        if self.upload_mapping:
            lines.extend(
                [
                    "",
                    "TLS Pane upload mapping:",
                    f"- CA certificate field: {self.upload_mapping['ca_certificate']}",
                    f"- Server certificate field: {self.upload_mapping['server_certificate']}",
                    f"- Server private-key field: {self.upload_mapping['server_private_key']}",
                ]
            )
        if self.reasons:
            lines.extend(["", "Reasons:", *(f"- {reason}" for reason in self.reasons)])
        if self.guidance:
            lines.extend(["", "Corrective guidance:", *(f"- {item}" for item in self.guidance)])
        return "\n".join(lines)


class RMQTTExportService:
    def __init__(self, openssl: OpenSSLService | None = None):
        self.openssl = openssl or OpenSSLService()
        self.inspector = InspectionService(self.openssl)
        self.validator = ValidationService(self.openssl)

    def check_directory(self, source: Path) -> RMQTTReadiness:
        source = source.expanduser().resolve(strict=False)
        checks = {
            "certificate_parsed": False,
            "ca_parsed": False,
            "private_key_parsed": False,
            "certificate_key_match": False,
            "chain_valid": False,
            "issuing_ca_verification": False,
            "complete_chain_valid": False,
            "purpose_valid": False,
            "san_present": False,
            "currently_valid": False,
            "ca_currently_valid": False,
            "root_currently_valid": True,
            "pem_valid": False,
            "permissions_valid": False,
            "chain_order_valid": True,
            "ca_chain_order_valid": True,
            "server_fullchain_order_valid": True,
            "no_forbidden_files": False,
        }
        reasons, guidance = [], []
        missing = [name for name in REQUIRED_FILES if not (source / name).is_file()]
        if missing:
            reasons.append("Missing required files: " + ", ".join(missing))
            guidance.append(
                "Generate or select a server directory containing ca.crt, server.crt and server.key."
            )
            return RMQTTReadiness(False, checks, reasons, guidance, files=list(REQUIRED_FILES))
        ca, cert, key = source / "ca.crt", source / "server.crt", source / "server.key"
        linked = [path.name for path in (ca, cert, key) if path.is_symlink()]
        if linked:
            reasons.append("Symbolic-link inputs are not allowed: " + ", ".join(linked))
            guidance.append(
                "Copy the real files into a private server-certificate directory and validate that directory."
            )
            return RMQTTReadiness(False, checks, reasons, guidance, files=list(REQUIRED_FILES))
        server_info = ca_info = root_info = None
        manifest = {}
        manifest_path = source / "manifest.json"
        if manifest_path.is_file() and not manifest_path.is_symlink():
            try:
                loaded = json.loads(manifest_path.read_text(encoding="utf-8"))
                manifest = loaded if isinstance(loaded, dict) else {}
            except (OSError, UnicodeError, json.JSONDecodeError):
                manifest = {}
        try:
            validate_certificate_pem(ca)
            validate_certificate_pem(cert)
            validate_private_key_pem(key)
            checks["pem_valid"] = True
        except Exception as exc:
            reasons.append(f"PEM validation failed: {exc}")
            guidance.append(
                "Use standard PEM files with the correct certificate/key boundaries, LF endings, and no BOM."
            )
        try:
            ca_info = self.inspector.inspect_certificate(ca)
            self.validator.validate_purpose(ca, "ca")
            checks["ca_parsed"] = True
        except Exception as exc:
            reasons.append(f"CA certificate could not be parsed: {exc}")
        try:
            server_info = self.inspector.inspect_certificate(cert)
            checks["certificate_parsed"] = True
        except Exception as exc:
            reasons.append(f"Server certificate could not be parsed: {exc}")
        try:
            self.openssl.run(["pkey", "-in", str(key), "-noout", "-check"])
            checks["private_key_parsed"] = True
        except Exception as exc:
            reasons.append(f"Server private key could not be parsed: {exc}")
            guidance.append(
                "Select the unencrypted server.key created with the server certificate."
            )
        if checks["certificate_parsed"] and checks["private_key_parsed"]:
            try:
                self.validator.certificate_matches_key(cert, key)
                checks["certificate_key_match"] = True
            except Exception as exc:
                reasons.append(str(exc))
                guidance.append("Select the private key generated with this server certificate.")
        root_ca = source / "root-ca.crt"
        trust_chain = source / "ca-chain.crt"
        ca_summary = self.inspector.certificate_summary(ca) if checks["ca_parsed"] else None
        server_summary = self.inspector.certificate_summary(cert) if checks["certificate_parsed"] else None
        hierarchy_type = "unknown"
        if ca_summary and server_summary and server_summary.issuer == ca_summary.subject:
            hierarchy_type = "root" if ca_summary.self_signed else "intermediate"
        manifest_type = manifest.get("issuing_ca_type")
        if manifest_type in {"root", "intermediate"} and hierarchy_type != "unknown" and manifest_type != hierarchy_type:
            reasons.append("Manifest issuing CA type conflicts with X.509 issuer properties.")
            hierarchy_type = "unknown"
        hierarchical = hierarchy_type == "intermediate"
        if hierarchical and root_ca.is_file() and not root_ca.is_symlink():
            try:
                root_info = self.inspector.inspect_certificate(root_ca)
                root_summary = self.inspector.certificate_summary(root_ca)
                if not root_summary.is_ca or not root_summary.self_signed:
                    reasons.append("root-ca.crt is not a self-signed Root CA certificate.")
                    root_info = None
                elif not self._currently_valid(root_info.not_before, root_info.not_after):
                    checks["root_currently_valid"] = False
                    reasons.append("Root CA certificate is expired or not yet valid.")
            except Exception as exc:
                reasons.append(f"Root CA certificate could not be parsed: {exc}")
        if hierarchical:
            if root_info:
                issuing_valid, issuing_detail = self.validator.verify_issuing_ca(
                    ca, root_ca, trust_chain if trust_chain.is_file() else None
                )
                valid, detail = self.validator.verify_leaf_hierarchy(
                    cert, ca, root_ca, trust_chain if trust_chain.is_file() else None, "sslserver"
                )
            else:
                issuing_valid, issuing_detail = False, "Root CA certificate not selected."
                valid, detail = False, "Root CA certificate not selected."
        elif hierarchy_type == "root":
            issuing_valid, issuing_detail = self.validator.verify_chain(cert, ca, purpose="sslserver")
            valid, detail = issuing_valid, issuing_detail
        else:
            issuing_valid, issuing_detail = False, "Issuing CA hierarchy could not be detected."
            valid, detail = False, issuing_detail
        checks["issuing_ca_verification"] = issuing_valid
        checks["complete_chain_valid"] = valid
        checks["chain_valid"] = valid
        if not issuing_valid:
            reasons.append("Issuing CA verification failed: " + issuing_detail.strip())
        if not valid:
            reasons.append("Complete chain verification failed: " + detail.strip())
            guidance.append(
                "Use the CA that signed server.crt and include required intermediates in correct order."
            )
        chain_service = ChainService(self.inspector)
        if hierarchical:
            try:
                checks["ca_chain_order_valid"] = trust_chain.is_file() and chain_service.validate_ca_chain(trust_chain)
            except Exception:
                checks["ca_chain_order_valid"] = False
            if not checks["ca_chain_order_valid"]:
                reasons.append("ca-chain.crt must contain Intermediate CA certificate(s), then the Root CA.")
        try:
            self.validator.validate_purpose(cert, "server")
            checks["purpose_valid"] = True
        except Exception as exc:
            reasons.append(str(exc))
            guidance.append("Regenerate the leaf certificate with CA:FALSE and serverAuth.")
        if server_info:
            checks["san_present"] = bool(server_info.dns_sans or server_info.ip_sans)
            checks["currently_valid"] = self._currently_valid(
                server_info.not_before, server_info.not_after
            )
            if not checks["san_present"]:
                reasons.append("Server certificate contains no DNS or IP SAN.")
            if not checks["currently_valid"]:
                reasons.append("Server certificate is expired or not yet valid.")
        if ca_info:
            checks["ca_currently_valid"] = self._currently_valid(
                ca_info.not_before, ca_info.not_after
            )
            if not checks["ca_currently_valid"]:
                reasons.append("CA certificate is expired or not yet valid.")
        checks["permissions_valid"] = is_private(key)
        if not checks["permissions_valid"]:
            reasons.append("server.key permissions are not 0600.")
            guidance.append("Set server.key to owner read/write only (0600).")
        forbidden = [
            p.name
            for p in source.iterdir()
            if (
                p.is_symlink()
                or p.name in FORBIDDEN_NAMES
                or (p.suffix == ".key" and p.name != "server.key")
                or p.name.endswith((".cnf", ".tmp", ".pass", ".password"))
            )
        ]
        checks["no_forbidden_files"] = not forbidden
        if forbidden:
            reasons.append("Forbidden or temporary files are present: " + ", ".join(forbidden))
            guidance.append(
                "Remove CA keys, logs, and temporary/configuration files from the export selection."
            )
        fullchain = source / "server-fullchain.crt"
        if hierarchical:
            try:
                checks["server_fullchain_order_valid"] = fullchain.is_file() and chain_service.validate_server_fullchain(fullchain, cert)
            except Exception:
                checks["server_fullchain_order_valid"] = False
            if not checks["server_fullchain_order_valid"]:
                reasons.append(
                    "server-fullchain.crt must contain Server then Intermediate CA certificate(s), without the Root CA."
                )
        checks["chain_order_valid"] = checks["ca_chain_order_valid"] and checks["server_fullchain_order_valid"]
        required_checks = [
            "certificate_parsed",
            "ca_parsed",
            "private_key_parsed",
            "certificate_key_match",
            "chain_valid",
            "issuing_ca_verification",
            "complete_chain_valid",
            "purpose_valid",
            "san_present",
            "currently_valid",
            "ca_currently_valid",
            "root_currently_valid",
            "pem_valid",
            "permissions_valid",
            "chain_order_valid",
            "no_forbidden_files",
        ]
        ready = all(checks[name] for name in required_checks)
        profile_name = str(manifest.get("profile_name") or manifest.get("common_name") or (server_summary.subject_common_name if server_summary else "server"))
        hierarchy_text = "Root CA → Intermediate CA → Server Certificate" if hierarchical else "Direct Root CA → Server Certificate" if hierarchy_type == "root" else "Not detected"
        upload_mapping = {
            "ca_certificate": "ca-chain.crt" if hierarchical else "ca.crt",
            "server_certificate": "server-fullchain.crt" if hierarchical else "server.crt",
            "server_private_key": "server.key",
        }
        files = list(REQUIRED_FILES) + (["root-ca.crt", "ca-chain.crt", "server-fullchain.crt"] if hierarchical else [])
        return RMQTTReadiness(ready, checks, reasons, guidance, server_info, ca_info, root_info, files, hierarchy_type, hierarchy_text, profile_name, upload_mapping)

    def export(
        self,
        source: Path,
        destination: Path,
        profile_name: str | None,
        listener_label: str,
        zip_output: bool = False,
        include_fullchain: bool = False,
        overwrite: bool = False,
    ) -> Path:
        readiness = self.check_directory(source)
        if not readiness.ready:
            raise ExportBundleError(readiness.headline + "\n" + readiness.structured_text())
        profile_name = readiness.profile_name if not profile_name else profile_name
        targets = LISTENER_TARGETS.get(listener_label)
        if targets is None:
            raise ExportBundleError("Unknown RMQTT listener target")
        source = source.resolve()
        destination = validate_output_path(destination)
        target = destination / f"rmqtt-tls-pane-{safe_name(profile_name, 'server')}"
        if source == target.resolve(strict=False) or source == destination.resolve(strict=False):
            raise ExportBundleError("Source and export destination must be different")
        if target.exists() and not overwrite:
            raise FileExistsError(f"Export target already exists: {target}")
        hierarchical = readiness.hierarchy_type == "intermediate"
        included = list(REQUIRED_FILES) + (
            ["root-ca.crt", "ca-chain.crt", "server-fullchain.crt"]
            if hierarchical
            else []
        )
        fullchain = source / "server-fullchain.crt"
        if include_fullchain and not hierarchical:
            if not fullchain.is_file() or not self._validate_chain_order(
                fullchain, source / "server.crt"
            ):
                raise ExportBundleError("A valid leaf-first server-fullchain.crt is required")
            included.append("server-fullchain.crt")
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(destination, 0o700)
        # Stage on the destination filesystem so publication via os.replace cannot
        # fail with EXDEV when /tmp and the managed workspace are separate mounts.
        with SecureTemporaryDirectory(parent=destination) as tmp:
            stage = tmp / target.name
            stage.mkdir(mode=0o700)
            for name in included:
                source_file = source / name
                shutil.copyfile(source_file, stage / name)
            os.chmod(stage / "server.key", 0o600)
            for name in included:
                if name != "server.key":
                    os.chmod(stage / name, 0o644)
            self._write_metadata(stage, profile_name, targets, readiness, included)
            if target.exists():
                shutil.rmtree(target)
            os.replace(stage, target)
        if zip_output:
            self._write_zip(target, overwrite)
        HistoryService().add(
            HistoryEntry(
                "rmqtt_tls_pane_export",
                profile_name,
                timestamp(),
                True,
                str(target),
                readiness.server_info.fingerprint,
                readiness.server_info.not_after,
                ca_fingerprint=readiness.ca_info.fingerprint,
                listener_targets=targets,
                rmqtt_tls_pane_ready=True,
            )
        )
        return target

    def _write_metadata(
        self,
        stage: Path,
        profile: str,
        targets: list[str],
        readiness: RMQTTReadiness,
        included: list[str],
    ) -> None:
        info, ca_info = readiness.server_info, readiness.ca_info
        manifest = Manifest(
            profile_type="rmqtt_server",
            profile_name=profile,
            generated_at=timestamp(),
            rmqtt_listener_targets=targets,
            certificate_subject=info.subject,
            certificate_issuer=info.issuer,
            serial_number=info.serial_number,
            not_before=info.not_before,
            not_after=info.not_after,
            remaining_days=info.remaining_days(),
            dns_sans=info.dns_sans,
            ip_sans=info.ip_sans,
            key_size=info.public_key_size,
            signature_algorithm=info.signature_algorithm,
            sha256_fingerprint=info.fingerprint,
            ca_sha256_fingerprint=ca_info.fingerprint,
            validation={**readiness.checks, "rmqtt_tls_pane_ready": readiness.ready},
            files={
                "ca_certificate": "ca.crt",
                "server_certificate": "server.crt",
                "server_private_key": "server.key",
                "full_chain": "server-fullchain.crt"
                if "server-fullchain.crt" in included
                else None,
            },
            issuing_ca_type="intermediate" if readiness.root_ca_info else "root",
            issuing_ca_subject=ca_info.subject,
            root_ca_subject=readiness.root_ca_info.subject if readiness.root_ca_info else ca_info.subject,
            certificate_chain=["server.crt", "ca.crt", "root-ca.crt"] if readiness.root_ca_info else ["server.crt", "ca.crt"],
            chain_files=(["ca-chain.crt", "server-fullchain.crt"] if readiness.root_ca_info else ["ca.crt"]),
        )
        atomic_write(stage / "manifest.json", manifest.to_json(), 0o644)
        details = self._details(profile, targets, readiness, included)
        atomic_write(stage / "certificate-details.txt", details, 0o644)
        atomic_write(stage / "README.txt", self._readme(details, included), 0o644)

    def _details(self, profile, targets, r, included):
        i, c = r.server_info, r.ca_info
        return (
            f"Profile: {profile}\nGenerated: {timestamp()}\nRMQTT listener targets: {', '.join(targets) or 'general'}\n"
            f"Subject: {i.subject}\nIssuer: {i.issuer}\nSerial number: {i.serial_number}\nValid from: {i.not_before}\nValid until: {i.not_after}\nRemaining days: {i.remaining_days()}\n"
            f"DNS SANs: {', '.join(i.dns_sans)}\nIP SANs: {', '.join(i.ip_sans)}\nKey algorithm: {i.public_key_algorithm or 'RSA'}\nKey size: {i.public_key_size}\nSignature algorithm: {i.signature_algorithm}\n"
            f"Certificate SHA-256 fingerprint: {i.fingerprint}\nIssuing CA SHA-256 fingerprint: {c.fingerprint}\nCA architecture: {'Intermediate CA with Root trust anchor' if r.root_ca_info else 'Single Root CA'}\nTrust-chain order: {'Intermediate CA, Root CA' if r.root_ca_info else 'Root CA'}\nServer full-chain contents: {'Server certificate, Intermediate CA (Root excluded)' if 'server-fullchain.crt' in included else 'not included'}\nIncluded files: {', '.join(included + ['certificate-details.txt', 'manifest.json', 'README.txt'])}\nExcluded sensitive files: root-ca.key, intermediate-ca.key, ca.key, server.csr, temporary files, logs, history\n"
            f"Issuing CA verification: PASS\nComplete chain verification to Root CA: PASS\nCA-chain order: PASS\nServer-fullchain order: PASS\n"
            f"TLS Pane CA certificate field: {r.upload_mapping['ca_certificate']}\nTLS Pane Server certificate field: {r.upload_mapping['server_certificate']}\nTLS Pane Server private-key field: {r.upload_mapping['server_private_key']}\n"
            "Certificate/key match: PASS\nCertificate purpose: PASS\nSAN validation: PASS\nRMQTT TLS Pane readiness: READY\n"
        )

    def _readme(self, details, included):
        return (
            "RMQTT TLS Pane Manual Upload Bundle\n\n" + details + "\nManual upload instructions:\n"
            "1. Open the RMQTT Admin Dashboard.\n2. Open System → TLS or the relevant TLS Pane.\n3. Select the intended MQTTS or WSS listener configuration.\n"
            f"4. Upload or select {self._mapping_value(details, 'TLS Pane CA certificate field')} as the trusted CA certificate.\n"
            f"5. Upload or select {self._mapping_value(details, 'TLS Pane Server certificate field')} as the server certificate.\n"
            f"6. Upload or select {self._mapping_value(details, 'TLS Pane Server private-key field')} as the server private key.\n"
            "7. Review the displayed certificate subject, SANs, issuer and expiry.\n8. Apply the pending TLS change through the Dashboard workflow.\n9. Test the listener from a controlled client.\n\n"
            "This bundle contains server.key. Store and transfer it securely.\nThe CA private key is not included. Never upload or distribute ca.key.\n\n"
            "The generated server.key uses restrictive permissions. When the TLS Pane stores or deploys the key, the final stored copy must remain readable only by the authorised RMQTT service or certificate-management process. Do not weaken the original key permissions unnecessarily.\n\n"
            "The TLS Certificate Manager did not modify RMQTT, Docker, the Admin Dashboard, listener configuration, or container state.\n"
        )

    @staticmethod
    def _mapping_value(details: str, label: str) -> str:
        prefix = label + ": "
        return next(
            (line.removeprefix(prefix) for line in details.splitlines() if line.startswith(prefix)),
            "server.key" if "private-key" in label else "server.crt",
        )

    def _write_zip(self, target: Path, overwrite: bool) -> None:
        archive = target.with_suffix(".zip")
        if archive.exists() and not overwrite:
            raise FileExistsError(f"ZIP already exists: {archive}")
        with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as handle:
            for path in sorted(target.iterdir()):
                if path.is_symlink() or not path.is_file():
                    raise ExportBundleError("Unsafe bundle entry")
                handle.write(path, f"{target.name}/{path.name}")
        os.chmod(archive, 0o600)

    def _validate_chain_order(self, chain: Path, leaf: Path) -> bool:
        try:
            return ChainService(self.inspector).validate_server_fullchain(chain, leaf)
        except Exception:
            return False

    @staticmethod
    def _currently_valid(not_before: str, not_after: str) -> bool:
        try:
            start = datetime.strptime(not_before, "%b %d %H:%M:%S %Y %Z").replace(
                tzinfo=timezone.utc
            )
            end = datetime.strptime(not_after, "%b %d %H:%M:%S %Y %Z").replace(tzinfo=timezone.utc)
            return start <= datetime.now(timezone.utc) <= end
        except ValueError:
            return False
