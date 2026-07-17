# TLS Certificate Manager 1.0.0

TLS Certificate Manager is an offline Ubuntu desktop application for generating,
inspecting, validating, organising, backing up, and exporting private TLS
certificate infrastructure.

Managed certificate profiles are protected by a master-password-backed encrypted
vault. Use the in-app Certificate Library and **Library…** selectors for managed
material; use **External…** only for files outside the vault.

## Install

Graphical installation:

1. Open the extracted release directory.
2. Double-click **Install TLS Certificate Manager.desktop**.
3. If prerequisites are reported missing, install them through your trusted Ubuntu
   package manager or system administrator, then retry.
4. Open **TLS Certificate Manager** from the application menu.

Terminal installation:

```bash
chmod +x install.sh
./install.sh
```

No Python environment or `pip` setup is required.

The per-user installer copies application files only under `~/.local/`. It does not
request `sudo`, invoke `pkexec`, or install operating-system packages.

## First launch

Create a strong master password and securely store the generated personal recovery
key. The application also supports five-question recovery and authenticated password
changes through Settings.

## Important scope boundary

The application does not automatically configure RMQTT, Docker, web servers,
brokers, operating-system trust stores, or the RMQTT Admin Dashboard. Certificate
deployment remains a manual administrator-controlled operation.

## Documentation

- [Installation Guide](docs/INSTALLATION_GUIDE.md)
- [User Guide](docs/USER_GUIDE.md)
- [PKI Operations Guide](docs/PKI_OPERATIONS.md)
- [Certificate Inspector Testing Guide](docs/CERTIFICATE_INSPECTOR_GUIDE.md)
- [Security Model](docs/SECURITY.md)
- [Architecture](docs/ARCHITECTURE.md)
- [Development and Testing](docs/DEVELOPMENT.md)
- [Troubleshooting](docs/TROUBLESHOOTING.md)
- [Changelog](docs/CHANGELOG.md)

General server/client downloads are created from **Export Bundles**. The separate
**RMQTT TLS Pane Export** pane adds RMQTT-specific readiness and manual upload guidance.

Documentation screenshots are maintained in the source project and intentionally
excluded from this installer package.

## Uninstall

Double-click **Uninstall TLS Certificate Manager.desktop**, or run:

```bash
chmod +x uninstall.sh
./uninstall.sh
```

The uninstaller can preserve the protected vault or permanently remove all
application data.

Licensed under the MIT License.

Developer: **Bibek Ganesh**
