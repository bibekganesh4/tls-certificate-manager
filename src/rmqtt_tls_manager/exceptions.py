class RMQTTTLSError(Exception):
    """Base application exception."""


class OpenSSLNotFoundError(RMQTTTLSError):
    pass


class OpenSSLExecutionError(RMQTTTLSError):
    pass


class InvalidCertificateError(RMQTTTLSError):
    pass


class InvalidPrivateKeyError(RMQTTTLSError):
    pass


class CertificateKeyMismatchError(RMQTTTLSError):
    pass


class CSRKeyMismatchError(RMQTTTLSError):
    pass


class CertificateExpiredError(RMQTTTLSError):
    pass


class InvalidCertificatePurposeError(RMQTTTLSError):
    pass


class UnsafePathError(RMQTTTLSError):
    pass


class FilePermissionError(RMQTTTLSError):
    pass


class ExportBundleError(RMQTTTLSError):
    pass


class SecretHandlingError(RMQTTTLSError):
    pass
