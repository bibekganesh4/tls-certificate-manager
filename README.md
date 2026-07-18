<div align="center">
  <img src="src/rmqtt_tls_manager/resources/images/app-icon.png" alt="TLS Certificate Manager icon" width="112">

  # TLS Certificate Manager

  **Free and open-source offline private PKI management for desktop Linux.**

  [![Python](https://img.shields.io/badge/Python-3.10%2B-3776AB?logo=python&logoColor=white)](https://www.python.org/)
  [![PySide6](https://img.shields.io/badge/UI-PySide6%20Qt%20Widgets-41CD52?logo=qt&logoColor=white)](https://doc.qt.io/qtforpython-6/)
  [![OpenSSL](https://img.shields.io/badge/PKI-OpenSSL%203-721412?logo=openssl&logoColor=white)](https://www.openssl.org/)
  [![Platform](https://img.shields.io/badge/Platform-Ubuntu%20x86__64-E95420?logo=ubuntu&logoColor=white)](docs/INSTALLATION_GUIDE.md)
  [![License](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)
</div>

## Project overview

**TLS Certificate Manager is free and open-source software.** It is a native PySide6
desktop application for generating, inspecting, validating, organising, protecting,
backing up, and exporting private TLS certificate infrastructure. It works completely
offline through the local OpenSSL executable. Certificates and private keys are never
uploaded: there is no account, subscription, cloud service, telemetry, or analytics.

Root CA, Intermediate CA, server, and client certificate workflows are supported,
alongside certificate inspection, chain validation, optional PKCS#12 creation,
general deployment exports, and a specialised RMQTT TLS Pane export workflow.

It supports standard X.509/PEM workflows for brokers, web servers, reverse proxies,
gateways, internal services, IoT deployments, and mutual-TLS clients. A dedicated
RMQTT TLS Pane workflow is included for administrators who need RMQTT-specific
readiness checks and manual upload guidance.

## Main features

- Root CA generation with encrypted RSA keys and critical `CA:TRUE, pathlen:1`.
- Intermediate CA generation with `CA:TRUE, pathlen:0` and complete hierarchy checks.
- Server certificates with required DNS/IP SANs and `serverAuth` EKU.
- Client certificates with `clientAuth`, optional key encryption, and optional PKCS#12.
- Role-aware Certificate Inspector for Root CA, Intermediate CA, server, and client files.
- Certificate/key, CSR/key, purpose, validity, chain-order, and trust verification.
- Application-only Vault Browser for managed profiles and individual files.
- Master-password-protected authenticated encrypted vault.
- Personal recovery key, optional five-question recovery, and password changes.
- Portable authenticated encrypted `.rtb` backups for recovery and migration.
- Platform-neutral server/client deployment bundles and optional ZIP archives.
- RMQTT TLS Pane readiness, listener metadata, upload mapping, and safe export.
- Modern Light, Dark, and System themes with responsive split-screen layouts.

## Certificate hierarchy

The recommended and validated production hierarchy is:

```text
Root Certificate Authority
└── Intermediate Issuing Certificate Authority
    ├── Server Certificate
    └── Client Certificate
```

Commercial defaults remain editable:

| Profile | Validity | RSA default | Key protection |
|---|---:|---:|---|
| Root CA | 3650 days | 4096 | Encrypted |
| Intermediate CA | 1825 days | 3072 | Encrypted |
| Server certificate | 180 days | 3072 | Unencrypted for unattended startup |
| Client certificate | 180 days | 3072 | Optional encryption |

RSA fields also accept validated custom sizes from 2048 through 16384 bits.

## Screenshots

| Overview | Root CA generation |
|---|---|
| ![Overview](docs/screenshots/01-overview.png) | ![Root CA generation](docs/screenshots/02-certificate-authority.png) |

| Intermediate CA generation | Server certificate generation |
|---|---|
| ![Intermediate CA generation](docs/screenshots/02a-intermediate-certificate-authority.png) | ![Server certificate generation](docs/screenshots/03-server-certificate.png) |

| Client certificate generation | Certificate Inspector |
|---|---|
| ![Client certificate generation](docs/screenshots/04-client-certificate.png) | ![Certificate Inspector](docs/screenshots/05-certificate-inspector.png) |

| Certificate Library | RMQTT TLS Pane Export |
|---|---|
| ![Certificate Library](docs/screenshots/06-certificate-library.png) | ![RMQTT TLS Pane Export](docs/screenshots/07-rmqtt-tls-pane-export.png) |

Additional screenshots are available in [`docs/screenshots/`](docs/screenshots/).

All screenshots use fictional, non-production identities and contain no passphrases,
private keys, personal email addresses, or sensitive host paths.

## Download and installation

### Standalone Ubuntu build

Download `tls-certificate-manager-v1.0.0.tar.gz` and
`SHA256SUMS.txt` from GitHub Releases. Verify and install it for the current user:

```bash
sha256sum --check SHA256SUMS.txt --ignore-missing
tar -xzf tls-certificate-manager-v1.0.0.tar.gz
cd tls-certificate-manager-v1.0.0-linux-x86_64
./install.sh
```

The application installs under `~/.local/`; application installation does not need
`sudo`. OpenSSL and compatible system runtime libraries must already be available.
The installer reports missing prerequisites without modifying the operating system.

### Source installation

```bash
git clone <repository-url>
cd openssl-tls-certificate-manager-gui-desktop
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install .
tls-certificate-manager
```

See the [Ubuntu Installation Guide](docs/INSTALLATION_GUIDE.md) for update and
uninstallation instructions.

## Quick start

1. Launch the application and create a strong master password.
2. Save the one-time recovery key somewhere separate and secure.
3. Create a Root CA using a fictional identity such as `Example Lab Root CA 2026`.
4. Create an Intermediate CA signed by that Root CA.
5. Create a server certificate with the exact DNS/IP SANs clients will use, or create
   a client certificate for mutual TLS.
6. Use **Certificate Inspector** to run the complete role-aware validation.
7. Use **Export Bundles** for general deployment, or **RMQTT TLS Pane Export** for
   RMQTT-specific manual upload guidance.

Never use documentation identities or test certificates in production.

## Certificate-generation workflow

```text
Root Certificate Authority (offline trust anchor)
└── Intermediate Issuing Certificate Authority (routine issuer)
    ├── Server Certificate (serverAuth + required SANs)
    └── Client Certificate (clientAuth; optional PKCS#12)
```

The application validates key matching, certificate purpose, current validity,
issuer continuity, trust chains, PEM structure, and chain ordering before publication.
Deployment and trust-store changes remain manual administrator actions.

## Security model

Managed profiles persist in an authenticated encrypted vault. When unlocked, the app
uses a private mode-`0700` runtime workspace and removes it during normal shutdown.
Passwords and passphrases are excluded from settings, logs, history, manifests,
reports, command previews, and exports. CA private keys are never included in
deployment bundles.

This is protection at rest—not an HSM. Root, malware, debuggers, or software running
as the same account while the vault is unlocked may still access sensitive runtime
material. Read the complete [Security Model](docs/SECURITY.md) before production use.

## Build from source

```bash
git clone <repository-url>
cd openssl-tls-certificate-manager-gui-desktop
python3 -m venv .venv
source .venv/bin/activate
python -m pip install --upgrade pip
python -m pip install -e '.[dev]'
tls-certificate-manager
```

Replace `<repository-url>` with the HTTPS or SSH URL shown by GitHub.

Build the standalone Ubuntu archive:

```bash
bash packaging/linux/build_linux_release.sh
```

## Verification and tests

```bash
python -m compileall src
QT_QPA_PLATFORM=offscreen python -m pytest
python -m ruff check src tests
```

Release checks also cover repository hygiene, version consistency, documentation
links, packaging, and prohibited certificate/key artifacts. See
[Development and Testing](docs/DEVELOPMENT.md) for the complete procedure.

## Supported platforms

- **Ubuntu Linux x86_64:** supported by the downloadable v1.0.0 build.
- **Other desktop Linux distributions:** source installation may work when Python,
  PySide6-compatible Qt libraries, and OpenSSL 3 are available; not release-tested.
- **Windows and macOS:** the source is designed with portable paths, but v1.0.0 does
  not provide or claim tested native installers.

## Documentation

- [User Guide](docs/USER_GUIDE.md)
- [PKI Operations Guide](docs/PKI_OPERATIONS.md)
- [Certificate Inspector Testing Guide](docs/CERTIFICATE_INSPECTOR_GUIDE.md)
- [Ubuntu Installation Guide](docs/INSTALLATION_GUIDE.md)
- [Security Model](docs/SECURITY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development and Testing](docs/DEVELOPMENT.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Changelog](docs/CHANGELOG.md)
- [GitHub Publishing Guide](docs/GITHUB_PUBLISHING_GUIDE.md)

## Known limitations

TLS Certificate Manager creates and exports certificate material. It does **not**
automatically configure RMQTT, Docker, brokers, web servers, operating-system trust
stores, the RMQTT Admin Dashboard, or any other target platform. Deployment,
activation, ownership, rollback, renewal, and endpoint testing remain administrator-
controlled operations.

Version 1.0.0 does not implement CRL issuance, OCSP, ACME, automated renewal, HSM
integration, or multi-user role-based access control.

## Contributing and security

Before opening a pull request, run the complete checks above and never commit private
keys, certificates, encrypted backups, recovery keys, passwords, or generated vault
data. See [Development and Testing](docs/DEVELOPMENT.md) for engineering guidance.

Read [CONTRIBUTING.md](CONTRIBUTING.md) before proposing changes. For vulnerabilities,
follow [SECURITY.md](SECURITY.md) and use GitHub Private Vulnerability Reporting when
available. Never attach real keys, passphrases, PKCS#12 bundles, recovery keys, or
production certificates to public issues.

## License

Released under the permissive [MIT License](LICENSE). You may use, copy, modify,
merge, publish, distribute, sublicense, and sell copies subject to its terms.

Developed by **Bibek Ganesh**.
