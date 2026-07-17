from dataclasses import dataclass, field
from pathlib import Path


COMMERCIAL_RECOMMENDED = "commercial_recommended"
LOCAL_RMQTT_TEST = "local_rmqtt_test"
CUSTOM = "custom"
ROOT_CA = "root"
INTERMEDIATE_CA = "intermediate"


@dataclass
class Subject:
    common_name: str
    organisation: str = ""
    organisational_unit: str = ""
    country: str = ""
    state: str = ""
    locality: str = ""
    email: str = ""


@dataclass
class CAProfile:
    display_name: str
    subject: Subject
    output_dir: Path
    validity_days: int = 3650
    key_size: int = 4096
    ca_type: str = ROOT_CA
    policy_preset: str = COMMERCIAL_RECOMMENDED
    parent_ca_profile: str | None = None
    signing_ca_certificate: Path | None = None
    signing_ca_private_key: Path | None = None
    root_ca_certificate: Path | None = None


@dataclass
class ServerProfile:
    profile_name: str
    subject: Subject
    ca_certificate: Path
    ca_private_key: Path
    output_dir: Path
    dns_sans: list[str] = field(default_factory=list)
    ip_sans: list[str] = field(default_factory=list)
    validity_days: int = 180
    key_size: int = 3072
    policy_preset: str = COMMERCIAL_RECOMMENDED
    issuing_ca_type: str = ROOT_CA
    root_ca_certificate: Path | None = None
    ca_chain: Path | None = None


@dataclass
class ClientProfile:
    name: str
    client_id: str
    subject: Subject
    ca_certificate: Path
    ca_private_key: Path
    output_dir: Path
    validity_days: int = 180
    key_size: int = 3072
    encrypt_key: bool = False
    generate_pkcs12: bool = False
    policy_preset: str = COMMERCIAL_RECOMMENDED
    issuing_ca_type: str = ROOT_CA
    root_ca_certificate: Path | None = None
    ca_chain: Path | None = None
