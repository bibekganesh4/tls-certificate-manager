import os
import json
import shutil
import zipfile
from pathlib import Path
from .inspection_service import InspectionService
from ..exceptions import ExportBundleError
from ..security.secure_paths import atomic_write, safe_name, validate_output_path
from ..security.temporary_files import SecureTemporaryDirectory


class ExportService:
    def __init__(self):
        self.inspector = InspectionService()

    def export_server(
        self, source: Path, destination: Path, zip_output=False, overwrite=False
    ) -> Path:
        required = {"ca.crt", "server.crt", "server.key", "manifest.json"}
        required.update(
            name
            for name in ("root-ca.crt", "ca-chain.crt", "server-fullchain.crt")
            if (Path(source) / name).is_file()
        )
        profile_name = self._profile_name(source, "server")
        return self._export(
            source,
            destination,
            f"tls-server-{safe_name(profile_name)}",
            required,
            False,
            zip_output,
            overwrite,
        )

    def export_client(
        self,
        source: Path,
        destination: Path,
        name: str,
        include_pkcs12=False,
        zip_output=False,
        overwrite=False,
    ) -> Path:
        required = {"ca.crt", "client.crt", "client.key", "manifest.json"}
        if include_pkcs12:
            required.add("client.p12")
        required.update(
            file_name
            for file_name in ("root-ca.crt", "ca-chain.crt")
            if (Path(source) / file_name).is_file()
        )
        if not name.strip():
            name = self._profile_name(source, "client")
        return self._export(
            source,
            destination,
            f"tls-client-{safe_name(name)}",
            required,
            True,
            zip_output,
            overwrite,
        )

    def _export(self, source, destination, bundle_name, required, is_client, zip_output, overwrite):
        source = Path(source).expanduser().resolve(strict=False)
        if not source.is_dir() or source.is_symlink():
            raise ExportBundleError("Select a valid generated certificate directory")
        destination = validate_output_path(Path(destination))
        missing = [
            name
            for name in required
            if not (source / name).is_file() or (source / name).is_symlink()
        ]
        if missing:
            raise ExportBundleError(
                "Missing or unsafe required files: " + ", ".join(sorted(missing))
            )
        target = destination / bundle_name
        if source == destination.resolve(strict=False) or source == target.resolve(strict=False):
            raise ExportBundleError("Source and export destination must be different")
        if target.is_symlink():
            raise ExportBundleError("Refusing to overwrite a symbolic-link export target")
        if target.exists() and not overwrite:
            raise FileExistsError(str(target))
        destination.mkdir(parents=True, exist_ok=True, mode=0o700)
        os.chmod(destination, 0o700)
        # Stage beside the destination so atomic publication works even when the
        # system temporary directory is mounted on another filesystem.
        with SecureTemporaryDirectory(parent=destination) as tmp:
            stage = tmp / bundle_name
            stage.mkdir(mode=0o700)
            for name in required:
                shutil.copyfile(source / name, stage / name)
            cert = stage / ("client.crt" if is_client else "server.crt")
            info = self.inspector.inspect_certificate(cert)
            details = f"Subject: {info.subject}\nIssuer: {info.issuer}\nValid from: {info.not_before}\nValid until: {info.not_after}\nDNS SANs: {', '.join(info.dns_sans)}\nIP SANs: {', '.join(info.ip_sans)}\nSHA-256 fingerprint: {info.fingerprint}\n"
            atomic_write(stage / "certificate-details.txt", details)
            included = ", ".join(sorted(required))
            readme = (
                "TLS Certificate Manager Manual Deployment Bundle\n\n"
                + (
                    "This server bundle contains certificate, trust, and private-key files for manual configuration on a compatible TLS server, broker, proxy, gateway, or application.\n"
                    if not is_client
                    else "This client identity bundle is for manual configuration on an authorised TLS client, device, workload, or application.\n"
                )
                + f"\nIncluded files: {included}, certificate-details.txt, README.txt\n"
                "\nReview the target platform's documentation to determine whether it expects ca.crt, ca-chain.crt, a separate leaf certificate, or a leaf-first full chain."
                "\nThe CA private key is never included. Protect private keys with owner-only (0600) permissions and transfer them securely."
                "\nThis application has not uploaded, installed, activated, or configured these files on any target platform.\n\n"
                + details
            )
            atomic_write(stage / "README.txt", readme)
            if target.exists():
                shutil.rmtree(target)
            os.replace(stage, target)
        key = target / ("client.key" if is_client else "server.key")
        os.chmod(key, 0o600)
        p12 = target / "client.p12"
        if p12.exists():
            os.chmod(p12, 0o600)
        for path in target.iterdir():
            if path.is_file() and path not in {key, p12}:
                os.chmod(path, 0o644)
        if zip_output:
            archive = target.with_suffix(".zip")
            if archive.is_symlink():
                raise ExportBundleError("Refusing to overwrite a symbolic-link ZIP target")
            if archive.exists() and not overwrite:
                raise FileExistsError(str(archive))
            with zipfile.ZipFile(archive, "w", zipfile.ZIP_DEFLATED) as zf:
                for f in sorted(target.iterdir()):
                    if f.is_symlink() or not f.is_file():
                        raise ExportBundleError("Unsafe bundle entry")
                    zf.write(f, f"{target.name}/{f.name}")
            os.chmod(archive, 0o600)
        return target

    @staticmethod
    def _profile_name(source: Path, fallback: str) -> str:
        manifest = Path(source) / "manifest.json"
        try:
            data = json.loads(manifest.read_text(encoding="utf-8"))
            value = data.get("profile_name") or data.get("common_name")
            if isinstance(value, str) and value.strip():
                return value
        except (OSError, UnicodeError, json.JSONDecodeError, AttributeError):
            pass
        return Path(source).name or fallback
