# TLS Certificate Manager v1.0.0

TLS Certificate Manager is a free and open-source offline OpenSSL desktop GUI for
private-PKI certificate generation, inspection, validation, backup, and export.

## Highlights

- Root and Intermediate CA workflows
- Server and client certificates with role-appropriate X.509 extensions
- Certificate Inspector, Certificate Library, PKCS#12, encrypted vault and backups
- General deployment bundles and specialised manual RMQTT TLS Pane exports

## Ubuntu download

Download these files together:

- `tls-certificate-manager-v1.0.0.tar.gz`
- `SHA256SUMS.txt`

Verify before extracting:

```bash
sha256sum --check SHA256SUMS.txt --ignore-missing
```

Then follow the [Installation Guide](docs/INSTALLATION_GUIDE.md).

## Security reminder

The application is offline and has no telemetry. Protect the master password,
recovery key, encrypted backups, and exported certificate material. Read
[SECURITY.md](SECURITY.md) and the [Security Model](docs/SECURITY.md).

## Compatibility

The packaged artifact targets Ubuntu Linux x86_64. Other platforms can run from
source where compatible Python, PySide6, Qt, and OpenSSL versions are available but
are not release-certified for v1.0.0.

## Changes

See [CHANGELOG.md](CHANGELOG.md).
