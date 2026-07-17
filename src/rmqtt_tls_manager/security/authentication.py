"""Master-password and offline recovery-key management."""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import secrets
import subprocess
import tempfile
import time
from pathlib import Path

from ..constants import AUTH_FILE
from ..exceptions import UnsafePathError
from .openssl_locator import openssl_executable
from .secure_paths import atomic_write, ensure_not_symlink

SCHEMA_VERSION = 2
MINIMUM_PASSWORD_LENGTH = 10
SCRYPT_N = 2**15
SCRYPT_R = 8
SCRYPT_P = 1
RECOVERY_QUESTIONS = (
    "What was the name of your first school?",
    "What city were you born in?",
    "What was the name of your first pet?",
    "What was your childhood nickname?",
    "What is the middle name of your oldest sibling?",
    "What street did you grow up on?",
    "What was the model of your first vehicle?",
    "What was the name of your favourite childhood teacher?",
)


class AuthenticationService:
    def __init__(self, path: Path = AUTH_FILE):
        self.path = Path(path)

    def is_configured(self) -> bool:
        return self.path.is_file() and not self.path.is_symlink()

    def schema_version(self) -> int:
        try:
            return int(self._payload().get("schema_version", 0))
        except (OSError, ValueError, json.JSONDecodeError, UnsafePathError):
            return 0

    @staticmethod
    def validate_new_password(password: str) -> None:
        if len(password) < MINIMUM_PASSWORD_LENGTH:
            raise ValueError(
                f"Master password must contain at least {MINIMUM_PASSWORD_LENGTH} characters."
            )
        if password.isspace():
            raise ValueError("Master password cannot contain only whitespace.")

    @staticmethod
    def _derive(secret: str, salt: bytes, length: int = 64) -> bytes:
        return hashlib.scrypt(
            secret.encode("utf-8"),
            salt=salt,
            n=SCRYPT_N,
            r=SCRYPT_R,
            p=SCRYPT_P,
            dklen=length,
            maxmem=64 * 1024 * 1024,
        )

    def configure(self, password: str) -> str:
        self.validate_new_password(password)
        vault_key = secrets.token_bytes(64)
        recovery_key = self.generate_recovery_key()
        payload = self._new_payload(password, vault_key, recovery_key)
        self._write(payload)
        return recovery_key

    def _new_payload(self, password: str, vault_key: bytes, recovery_key: str) -> dict:
        password_salt = secrets.token_bytes(16)
        recovery_salt = secrets.token_bytes(16)
        password_material = self._derive(password, password_salt)
        recovery_material = self._derive(self.normalise_recovery_key(recovery_key), recovery_salt)
        return {
            "schema_version": SCHEMA_VERSION,
            "algorithm": "scrypt",
            "created_at": int(time.time()),
            "password_salt": password_salt.hex(),
            "password_verifier": hmac.new(
                password_material[32:], b"password-verifier", hashlib.sha256
            ).hexdigest(),
            "password_envelope": self._wrap(vault_key, password_material),
            "recovery_salt": recovery_salt.hex(),
            "recovery_verifier": hmac.new(
                recovery_material[32:], b"recovery-verifier", hashlib.sha256
            ).hexdigest(),
            "recovery_envelope": self._wrap(vault_key, recovery_material),
            "security_questions": None,
        }

    def verify(self, password: str) -> bool:
        try:
            payload = self._payload()
            if payload.get("schema_version") == 1:
                salt = bytes.fromhex(payload["salt"])
                candidate = self._derive(password, salt, 32)
                return hmac.compare_digest(candidate.hex(), payload["verifier"])
            material = self._derive(password, bytes.fromhex(payload["password_salt"]))
            verifier = hmac.new(
                material[32:], b"password-verifier", hashlib.sha256
            ).hexdigest()
            return hmac.compare_digest(verifier, payload["password_verifier"])
        except (OSError, ValueError, KeyError, json.JSONDecodeError, UnsafePathError):
            return False

    def vault_key(self, password: str) -> bytes:
        payload = self._payload()
        if payload.get("schema_version") == 1:
            salt = bytes.fromhex(payload["salt"])
            return self._derive(password, salt + b"\x00rmqtt-vault-v1")
        if not self.verify(password):
            raise ValueError("Incorrect master password")
        material = self._derive(password, bytes.fromhex(payload["password_salt"]))
        return self._unwrap(payload["password_envelope"], material)

    def migrate_legacy(self, password: str) -> str | None:
        if self.schema_version() != 1:
            return None
        vault_key = self.vault_key(password)
        recovery_key = self.generate_recovery_key()
        self._write(self._new_payload(password, vault_key, recovery_key))
        return recovery_key

    def recover_with_key(self, recovery_key: str, new_password: str) -> bytes:
        self.validate_new_password(new_password)
        payload = self._payload()
        material = self._derive(
            self.normalise_recovery_key(recovery_key),
            bytes.fromhex(payload["recovery_salt"]),
        )
        verifier = hmac.new(
            material[32:], b"recovery-verifier", hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(verifier, payload["recovery_verifier"]):
            raise ValueError("Recovery key is incorrect")
        vault_key = self._unwrap(payload["recovery_envelope"], material)
        self._replace_password(payload, new_password, vault_key)
        return vault_key

    def change_password(self, current_password: str, new_password: str) -> bytes:
        """Replace the password envelope without changing the protected vault key."""
        self.validate_new_password(new_password)
        if not current_password:
            raise ValueError("Current master password is required")
        if not self.verify(current_password):
            raise ValueError("Current master password is incorrect")
        if hmac.compare_digest(current_password, new_password):
            raise ValueError("New master password must be different from the current password")
        payload = self._payload()
        vault_key = self.vault_key(current_password)
        self._replace_password(payload, new_password, vault_key)
        return vault_key

    def configure_security_questions(
        self, vault_key: bytes, questions_and_answers: list[tuple[str, str]]
    ) -> None:
        if len(questions_and_answers) != 5:
            raise ValueError("Exactly five security questions are required")
        questions = [question for question, _answer in questions_and_answers]
        if len(set(questions)) != 5 or any(question not in RECOVERY_QUESTIONS for question in questions):
            raise ValueError("Select five different supported security questions")
        if any(not self.normalise_answer(answer) for _question, answer in questions_and_answers):
            raise ValueError("Every security answer is required")
        payload = self._payload()
        salt = secrets.token_bytes(16)
        combined = self._combined_answers(questions_and_answers)
        material = self._derive(combined, salt)
        payload["security_questions"] = {
            "questions": questions,
            "salt": salt.hex(),
            "verifier": hmac.new(
                material[32:], b"questions-verifier", hashlib.sha256
            ).hexdigest(),
            "envelope": self._wrap(vault_key, material),
        }
        self._write(payload)

    def security_questions(self) -> list[str]:
        if not self.is_configured():
            return []
        try:
            data = self._payload().get("security_questions")
        except (OSError, ValueError, json.JSONDecodeError, UnsafePathError):
            return []
        return list(data.get("questions", [])) if isinstance(data, dict) else []

    def recover_with_answers(
        self, answers: list[str], new_password: str
    ) -> bytes:
        self.validate_new_password(new_password)
        payload = self._payload()
        data = payload.get("security_questions")
        if not isinstance(data, dict) or len(data.get("questions", [])) != 5:
            raise ValueError("Security-question recovery has not been configured")
        if len(answers) != 5:
            raise ValueError("Answer all five security questions")
        combined = self._combined_answers(list(zip(data["questions"], answers)))
        material = self._derive(combined, bytes.fromhex(data["salt"]))
        verifier = hmac.new(
            material[32:], b"questions-verifier", hashlib.sha256
        ).hexdigest()
        if not hmac.compare_digest(verifier, data["verifier"]):
            raise ValueError("Security-question answers are incorrect")
        vault_key = self._unwrap(data["envelope"], material)
        self._replace_password(payload, new_password, vault_key)
        return vault_key

    def rotate_recovery_key(self, vault_key: bytes) -> str:
        payload = self._payload()
        recovery_key = self.generate_recovery_key()
        salt = secrets.token_bytes(16)
        material = self._derive(self.normalise_recovery_key(recovery_key), salt)
        payload.update(
            recovery_salt=salt.hex(),
            recovery_verifier=hmac.new(
                material[32:], b"recovery-verifier", hashlib.sha256
            ).hexdigest(),
            recovery_envelope=self._wrap(vault_key, material),
        )
        self._write(payload)
        return recovery_key

    def _replace_password(self, payload: dict, password: str, vault_key: bytes) -> None:
        salt = secrets.token_bytes(16)
        material = self._derive(password, salt)
        payload.update(
            password_salt=salt.hex(),
            password_verifier=hmac.new(
                material[32:], b"password-verifier", hashlib.sha256
            ).hexdigest(),
            password_envelope=self._wrap(vault_key, material),
        )
        payload.pop("salt", None)
        payload.pop("verifier", None)
        payload["schema_version"] = SCHEMA_VERSION
        self._write(payload)

    @staticmethod
    def generate_recovery_key() -> str:
        raw = secrets.token_hex(24).upper()
        return "RMQTT-" + "-".join(raw[index : index + 4] for index in range(0, len(raw), 4))

    @staticmethod
    def normalise_recovery_key(value: str) -> str:
        return "".join(character for character in value.upper() if character.isalnum())

    @staticmethod
    def normalise_answer(value: str) -> str:
        return " ".join(value.casefold().strip().split())

    def _combined_answers(self, values: list[tuple[str, str]]) -> str:
        return "\n".join(
            f"{question}\0{self.normalise_answer(answer)}" for question, answer in values
        )

    def _payload(self) -> dict:
        ensure_not_symlink(self.path)
        return json.loads(self.path.read_text(encoding="utf-8"))

    def _write(self, payload: dict) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        self.path.parent.chmod(0o700)
        atomic_write(self.path, json.dumps(payload, sort_keys=True, indent=2) + "\n", 0o600)

    @staticmethod
    def _wrap(data: bytes, material: bytes) -> dict:
        key, auth = material[:32], material[32:]
        iv = secrets.token_bytes(16)
        with tempfile.TemporaryDirectory(prefix="rmqtt-key-wrap-") as raw:
            source, target = Path(raw) / "plain", Path(raw) / "cipher"
            source.write_bytes(data)
            AuthenticationService._crypt(source, target, key, iv, False)
            cipher = target.read_bytes()
        return {
            "iv": iv.hex(),
            "ciphertext": cipher.hex(),
            "tag": hmac.new(auth, iv + cipher, hashlib.sha256).hexdigest(),
        }

    @staticmethod
    def _unwrap(envelope: dict, material: bytes) -> bytes:
        key, auth = material[:32], material[32:]
        iv, cipher = bytes.fromhex(envelope["iv"]), bytes.fromhex(envelope["ciphertext"])
        expected = hmac.new(auth, iv + cipher, hashlib.sha256).hexdigest()
        if not hmac.compare_digest(expected, envelope["tag"]):
            raise ValueError("Recovery authentication failed")
        with tempfile.TemporaryDirectory(prefix="rmqtt-key-unwrap-") as raw:
            source, target = Path(raw) / "cipher", Path(raw) / "plain"
            source.write_bytes(cipher)
            AuthenticationService._crypt(source, target, key, iv, True)
            return target.read_bytes()

    @staticmethod
    def _crypt(source: Path, target: Path, key: bytes, iv: bytes, decrypt: bool) -> None:
        result = subprocess.run(
            [
                openssl_executable(), "enc", "-aes-256-ctr", "-d" if decrypt else "-e",
                "-nosalt", "-K", key.hex(), "-iv", iv.hex(),
                "-in", str(source), "-out", str(target),
            ],
            capture_output=True, check=False, timeout=30,
        )
        if result.returncode:
            raise ValueError("OpenSSL key protection operation failed")

    def secure_permissions(self) -> None:
        if self.path.exists() and not self.path.is_symlink():
            os.chmod(self.path, 0o600)
