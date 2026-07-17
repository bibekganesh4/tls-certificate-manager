import json
from dataclasses import asdict, dataclass
from pathlib import Path
from uuid import uuid4
from ..constants import HISTORY_FILE
from ..security.secure_paths import atomic_write


@dataclass
class HistoryEntry:
    operation_type: str
    profile_name: str
    timestamp: str
    success: bool
    output_directory: str = ""
    fingerprint: str = ""
    expiry_date: str = ""
    error_category: str = ""
    ca_fingerprint: str = ""
    listener_targets: list[str] = None
    rmqtt_tls_pane_ready: bool | None = None
    generated_files: list[str] = None
    id: str = ""

    def __post_init__(self):
        self.id = self.id or uuid4().hex
        self.listener_targets = list(self.listener_targets or [])
        self.generated_files = list(self.generated_files or [])


class HistoryService:
    def __init__(self, path: Path = HISTORY_FILE):
        self.path = path

    def load(self) -> list[dict]:
        if not self.path.exists():
            return []
        try:
            data = json.loads(self.path.read_text())
            return data if isinstance(data, list) else []
        except json.JSONDecodeError:
            backup = self.path.with_suffix(".corrupt.json")
            try:
                atomic_write(backup, self.path.read_bytes(), 0o600)
            except OSError:
                pass
            return []
        except OSError:
            return []

    def add(self, entry: HistoryEntry) -> None:
        rows = self.load()
        rows.insert(0, asdict(entry))
        atomic_write(self.path, json.dumps(rows, indent=2) + "\n", 0o600)

    def remove(self, entry_id: str) -> None:
        atomic_write(
            self.path,
            json.dumps([x for x in self.load() if x.get("id") != entry_id], indent=2) + "\n",
            0o600,
        )

    def clear(self) -> None:
        atomic_write(self.path, "[]\n", 0o600)
