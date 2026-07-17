import os
import shutil
import tempfile
from pathlib import Path


class SecureTemporaryDirectory:
    def __init__(self, parent: Path | None = None):
        self.parent = Path(parent) if parent is not None else None

    def __enter__(self) -> Path:
        self.path = Path(
            tempfile.mkdtemp(
                prefix=".rmqtt-tls-stage-" if self.parent else "rmqtt-tls-",
                dir=str(self.parent) if self.parent else None,
            )
        )
        os.chmod(self.path, 0o700)
        return self.path

    def __exit__(self, *_: object) -> None:
        shutil.rmtree(self.path, ignore_errors=True)
