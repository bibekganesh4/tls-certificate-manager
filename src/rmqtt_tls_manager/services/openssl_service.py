import logging
import shutil
import subprocess
from dataclasses import dataclass
from ..exceptions import OpenSSLExecutionError, OpenSSLNotFoundError
from ..security.openssl_locator import openssl_executable
from ..security.redaction import redact_command, redact_text

LOG = logging.getLogger(__name__)


@dataclass
class CommandResult:
    stdout: str
    stderr: str
    returncode: int
    preview: list[str]


class OpenSSLService:
    def __init__(self, executable: str | None = None, timeout: int = 60):
        self.executable, self.timeout = executable or openssl_executable(), timeout

    @property
    def available(self) -> bool:
        return shutil.which(self.executable) is not None

    def version(self) -> str:
        if not self.available:
            return "Unavailable"
        return self.run(["version"]).stdout.strip()

    def run(
        self,
        args: list[str],
        *,
        stdin_secret: str | None = None,
        timeout: int | None = None,
        check: bool = True,
    ) -> CommandResult:
        if not self.available:
            raise OpenSSLNotFoundError(
                "OpenSSL was not found. Install OpenSSL for this operating system."
            )
        command = [self.executable, *map(str, args)]
        preview = redact_command(command)
        LOG.info("OpenSSL operation: %s", " ".join(preview))
        try:
            completed = subprocess.run(
                command,
                input=stdin_secret,
                capture_output=True,
                text=True,
                timeout=timeout or self.timeout,
                check=False,
            )
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise OpenSSLExecutionError(redact_text(exc)) from exc
        if check and completed.returncode:
            raise OpenSSLExecutionError(redact_text(completed.stderr.strip() or "OpenSSL failed"))
        return CommandResult(
            completed.stdout, redact_text(completed.stderr), completed.returncode, preview
        )

    @staticmethod
    def subject_arg(subject) -> str:
        fields = [
            ("C", subject.country),
            ("ST", subject.state),
            ("L", subject.locality),
            ("O", subject.organisation),
            ("OU", subject.organisational_unit),
            ("CN", subject.common_name),
            ("emailAddress", subject.email),
        ]

        def esc(v: str) -> str:
            return v.replace("\\", "\\\\").replace("/", "\\/")

        return "".join(f"/{key}={esc(value)}" for key, value in fields if value)
