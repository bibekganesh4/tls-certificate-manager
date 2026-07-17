from dataclasses import asdict, dataclass, field
import json

from rmqtt_tls_manager import __version__
from rmqtt_tls_manager.constants import APP_NAME


@dataclass
class Manifest:
    schema_version: int = 2
    application: dict[str, str] = field(
        default_factory=lambda: {"name": APP_NAME, "version": __version__}
    )
    profile_type: str = ""
    profile_name: str = ""
    common_name: str = ""
    directory_name: str = ""
    generated_at: str = ""
    rmqtt_listener_targets: list[str] = field(default_factory=list)
    certificate_subject: dict[str, str] = field(default_factory=dict)
    certificate_issuer: dict[str, str] = field(default_factory=dict)
    serial_number: str = ""
    not_before: str = ""
    not_after: str = ""
    remaining_days: int | None = None
    dns_sans: list[str] = field(default_factory=list)
    ip_sans: list[str] = field(default_factory=list)
    key_algorithm: str = "RSA"
    key_size: int = 3072
    signature_algorithm: str = ""
    sha256_fingerprint: str = ""
    ca_sha256_fingerprint: str = ""
    validation: dict[str, bool] = field(default_factory=dict)
    files: dict[str, str | None] = field(default_factory=dict)
    ca_type: str | None = None
    parent_ca_profile: str | None = None
    issuer_common_name: str = ""
    path_length: int | None = None
    certificate_chain: list[str] = field(default_factory=list)
    policy_preset: str = "custom"
    policy: str = ""
    validity_days: int | None = None
    issuing_ca_type: str | None = None
    issuing_ca_subject: dict[str, str] = field(default_factory=dict)
    root_ca_subject: dict[str, str] = field(default_factory=dict)
    chain_files: list[str] = field(default_factory=list)
    certificate_file: str | None = None
    private_key_file: str | None = None
    csr_file: str | None = None
    root_certificate_file: str | None = None
    chain_file: str | None = None

    def to_json(self) -> str:
        text = json.dumps(asdict(self), indent=2, sort_keys=True) + "\n"
        lowered = text.lower()
        if any(word in lowered for word in ("passphrase", "password", "private_key_contents")):
            raise ValueError("Manifest contains a forbidden secret field")
        return text
