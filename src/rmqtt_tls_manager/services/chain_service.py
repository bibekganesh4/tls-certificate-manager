"""Certificate-only chain construction and ordering validation."""

from pathlib import Path

from ..security.pem import validate_certificate_pem
from ..security.secure_paths import atomic_write
from ..security.temporary_files import SecureTemporaryDirectory
from .inspection_service import InspectionService


def certificate_blocks(path: Path) -> list[bytes]:
    data = validate_certificate_pem(path, allow_chain=True)
    marker = b"-----END CERTIFICATE-----\n"
    blocks = []
    for part in data.split(marker):
        if part.strip():
            blocks.append(part.lstrip() + marker)
    if len(blocks) != len(set(blocks)):
        raise ValueError("Certificate chain contains duplicate certificates")
    return blocks


class ChainService:
    def __init__(self, inspector: InspectionService | None = None):
        self.inspector = inspector or InspectionService()

    def write_chain(self, output: Path, certificates: list[Path]) -> None:
        blocks: list[bytes] = []
        for certificate in certificates:
            blocks.extend(certificate_blocks(certificate))
        if len(blocks) != len(set(blocks)):
            raise ValueError("Certificate chain contains duplicate certificates")
        atomic_write(output, b"".join(blocks), 0o644)

    def validate_order(self, chain: Path) -> bool:
        blocks = certificate_blocks(chain)
        if len(blocks) < 2:
            return True
        with SecureTemporaryDirectory() as directory:
            infos = []
            for index, block in enumerate(blocks):
                path = directory / f"chain-check-{index}.crt"
                atomic_write(path, block, 0o600)
                infos.append(self.inspector.certificate_summary(path))
            return all(infos[index].issuer == infos[index + 1].subject for index in range(len(infos) - 1))

    def validate_ca_chain(self, chain: Path) -> bool:
        blocks = certificate_blocks(chain)
        if len(blocks) < 2:
            return False
        with SecureTemporaryDirectory() as directory:
            summaries = []
            for index, block in enumerate(blocks):
                path = directory / f"ca-{index}.crt"
                atomic_write(path, block, 0o600)
                summaries.append(self.inspector.certificate_summary(path))
        return (
            all(item.is_ca for item in summaries)
            and all(not item.self_signed for item in summaries[:-1])
            and summaries[-1].self_signed
            and all(
                summaries[index].issuer == summaries[index + 1].subject
                for index in range(len(summaries) - 1)
            )
        )

    def validate_server_fullchain(self, chain: Path, server: Path) -> bool:
        blocks = certificate_blocks(chain)
        if not blocks:
            return False
        with SecureTemporaryDirectory() as directory:
            summaries = []
            for index, block in enumerate(blocks):
                path = directory / f"server-chain-{index}.crt"
                atomic_write(path, block, 0o600)
                summaries.append(self.inspector.certificate_summary(path))
        leaf = self.inspector.certificate_summary(server)
        return (
            summaries[0].sha256_fingerprint == leaf.sha256_fingerprint
            and all(item.is_ca and not item.self_signed for item in summaries[1:])
            and all(
                summaries[index].issuer == summaries[index + 1].subject
                for index in range(len(summaries) - 1)
            )
        )
