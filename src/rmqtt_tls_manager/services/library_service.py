"""Safe discovery of generated certificate profiles and export bundles."""

from dataclasses import dataclass, field
import json
from pathlib import Path

from ..constants import DEFAULT_OUTPUT
from .history_service import HistoryService

KNOWN_FILES = {
    "ca.crt",
    "ca.key",
    "root-ca.crt",
    "root-ca.key",
    "intermediate-ca.crt",
    "intermediate-ca.key",
    "intermediate-ca.csr",
    "ca-chain.crt",
    "server.crt",
    "server.key",
    "server.csr",
    "server-fullchain.crt",
    "client.crt",
    "client.key",
    "client.csr",
    "client.p12",
    "manifest.json",
    "certificate-details.txt",
    "README.txt",
}


@dataclass
class LibraryProfile:
    name: str
    profile_type: str
    directory: Path
    files: list[Path] = field(default_factory=list)
    manifest: dict = field(default_factory=dict)

    @property
    def category(self) -> str:
        return {
            "ca": "Certificate Authorities",
            "root_ca": "Certificate Authorities",
            "intermediate_ca": "Certificate Authorities",
            "certificate_authority": "Certificate Authorities",
            "server": "Server Certificates",
            "client": "Client Certificates",
            "rmqtt_server": "RMQTT TLS Pane Exports",
        }.get(self.profile_type, "Other Certificate Outputs")

    @property
    def subcategory(self) -> str | None:
        ca_type = self.manifest.get("ca_type")
        if self.profile_type == "root_ca" or ca_type == "root":
            return "Root CA Profiles"
        if self.profile_type == "intermediate_ca" or ca_type == "intermediate":
            return "Intermediate CA Profiles"
        return None


class LibraryService:
    def __init__(self, root: Path = DEFAULT_OUTPUT, history: HistoryService | None = None):
        self.root = root.expanduser()
        self.history = history or HistoryService()

    def ensure_structure(self) -> dict[str, Path]:
        directories = {
            "ca": self.root / "certificate-authorities",
            "server": self.root / "server-certificates",
            "client": self.root / "client-certificates",
            "exports": self.root / "rmqtt-tls-pane-exports",
            "bundle_exports": self.root / "exports",
        }
        self.root.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.root.chmod(0o700)
        for path in directories.values():
            path.mkdir(parents=True, exist_ok=True, mode=0o700)
            path.chmod(0o700)
        return directories

    def discover(self) -> list[LibraryProfile]:
        """Discover profiles physically present inside the managed library.

        History is deliberately not an inventory source: clearing operation history
        must never make existing certificate profiles disappear from the library.
        """
        candidates: set[Path] = set()
        if self.root.is_dir() and not self.root.is_symlink():
            for manifest in self.root.rglob("manifest.json"):
                if not manifest.is_symlink() and self._inside_root(manifest):
                    candidates.add(manifest.parent.resolve())
        profiles = [profile for directory in candidates if (profile := self._load(directory))]
        return sorted(
            profiles, key=lambda item: (item.category, item.name.casefold(), str(item.directory))
        )

    def root_profiles(self) -> list[LibraryProfile]:
        """Return managed Root profiles, including untyped legacy ca.crt/ca.key profiles."""
        roots = []
        for profile in self.discover():
            ca_type = str(profile.manifest.get("ca_type") or "")
            if ca_type == "intermediate" or profile.profile_type == "intermediate_ca":
                continue
            canonical = resolve_root_ca_files(profile.directory)
            if canonical and (
                ca_type == "root"
                or profile.profile_type == "root_ca"
                or profile.profile_type in {"ca", "certificate_authority"}
            ):
                roots.append(profile)
        return roots

    def _load(self, directory: Path) -> LibraryProfile | None:
        try:
            manifest = json.loads((directory / "manifest.json").read_text(encoding="utf-8"))
            if not isinstance(manifest, dict):
                return None
        except (OSError, UnicodeError, json.JSONDecodeError):
            return None
        files = [
            path
            for path in sorted(directory.iterdir())
            if path.is_file() and not path.is_symlink() and path.name in KNOWN_FILES
        ]
        subject = manifest.get("certificate_subject")
        common_name = subject.get("CN") if isinstance(subject, dict) else None
        return LibraryProfile(
            str(
                manifest.get("profile_name")
                or manifest.get("common_name")
                or common_name
                or directory.name
            ),
            str(manifest.get("profile_type") or "unknown"),
            directory,
            files,
            manifest,
        )

    def _inside_root(self, path: Path) -> bool:
        try:
            path.resolve().relative_to(self.root.resolve())
            return True
        except ValueError:
            return False


def resolve_root_ca_files(directory: Path) -> tuple[Path, Path] | None:
    """Resolve canonical Root names first and legacy generic names second."""
    directory = Path(directory)
    for certificate_name, key_name in (
        ("root-ca.crt", "root-ca.key"),
        ("ca.crt", "ca.key"),
    ):
        certificate = directory / certificate_name
        private_key = directory / key_name
        if (
            certificate.is_file()
            and private_key.is_file()
            and not certificate.is_symlink()
            and not private_key.is_symlink()
        ):
            return certificate, private_key
    return None
