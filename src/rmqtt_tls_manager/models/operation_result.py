from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class OperationResult:
    success: bool
    message: str
    output_dir: Path | None = None
    files: dict[str, Path] = field(default_factory=dict)
    details: str = ""
    command_preview: list[str] = field(default_factory=list)
