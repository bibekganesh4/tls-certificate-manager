import logging
import re
from collections.abc import Iterable

SECRET_FLAGS = {"-pass", "-passin", "-passout", "-password"}
PEM_KEY = re.compile(
    r"-----BEGIN (?:ENCRYPTED |RSA |EC )?PRIVATE KEY-----.*?-----END (?:ENCRYPTED |RSA |EC )?PRIVATE KEY-----",
    re.S,
)


def redact_text(value: object) -> str:
    text = str(value)
    text = PEM_KEY.sub("[REDACTED PRIVATE KEY]", text)
    text = re.sub(r"(?i)(passphrase|password|secret)(\s*[=:]\s*)\S+", r"\1\2********", text)
    text = re.sub(r"(?i)(pass(?:in|out)?)(:|=)([^\s]+)", r"\1\2********", text)
    return text


def redact_command(args: Iterable[str]) -> list[str]:
    result, hide_next = [], False
    for item in args:
        if hide_next:
            result.append("********")
            hide_next = False
        elif item in SECRET_FLAGS:
            result.append(item)
            hide_next = True
        elif item.startswith("pass:"):
            result.append("pass:********")
        else:
            result.append(redact_text(item))
    return result


class RedactingFilter(logging.Filter):
    def filter(self, record: logging.LogRecord) -> bool:
        record.msg = redact_text(record.getMessage())
        record.args = ()
        return True
