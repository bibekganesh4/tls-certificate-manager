# Architecture

> **Compatibility note:** the Python import package `rmqtt_tls_manager` and Linux
> application ID `rmqtt-tls-manager` are retained so upgrades continue to find
> existing encrypted vaults and settings. The public product and distribution name is
> **TLS Certificate Manager**.

## Overview

TLS Certificate Manager uses Python, PySide6 Qt Widgets, and the system OpenSSL CLI.
The application is layered so UI code does not construct OpenSSL commands directly.

```text
Qt Widgets UI
    ↓
Background workers
    ↓
Certificate and export services
    ↓
Validation, inspection, and security utilities
    ↓
OpenSSL CLI and protected filesystem storage
```

## Source layout

```text
src/rmqtt_tls_manager/
├── application.py
├── constants.py
├── models/
├── security/
├── services/
├── ui/
│   ├── dialogs/
│   ├── pages/
│   └── workers.py
└── resources/
```

## Application layer

`application.py` creates the Qt application, applies the selected theme, runs
authentication, unlocks the vault, prepares the managed workspace, opens the main
window, and closes the active vault during normal shutdown.

## UI layer

The UI uses Qt Widgets with a grouped sidebar and stacked pages. Page classes collect
and validate form data, start background work, and render structured results. They do
not directly assemble certificate-generation commands.

Long-running operations use retained `QRunnable` workers and Qt signals. Widgets are
updated only on the GUI thread.

## Service layer

Major services include:

- CA creation and import;
- server and client certificate generation;
- OpenSSL execution;
- structured inspection;
- certificate and chain validation;
- chain-order validation;
- RMQTT compatibility and export;
- general deployment export;
- Certificate Library discovery;
- application-only Vault Browser and logical managed-file references;
- history;
- encrypted backup and restore;
- profile download.

Services accept typed profile models and filesystem paths, stage outputs privately,
validate completed material, and publish complete directories.

## Models

Dataclasses represent certificate subjects, CA/server/client profiles, manifests,
operation results, inspection summaries, test statuses, and certificate roles.
Models carry non-sensitive metadata only.

## OpenSSL boundary

`OpenSSLService` is the central process boundary. It:

- locates the system OpenSSL executable;
- runs argument arrays without a shell;
- captures output;
- applies timeouts;
- converts failures into typed exceptions;
- supplies redacted command previews.

Temporary OpenSSL configuration and secret files are created through security
utilities and excluded from final output.

## Storage

Stable application paths:

```text
~/.config/rmqtt-tls-manager/
~/.local/share/rmqtt-tls-manager/
~/.local/share/rmqtt-tls-manager/logs/
~/.local/share/rmqtt-tls-manager/history.json
~/.local/share/rmqtt-tls-manager/vault/managed-vault.rtv
```

`managed-vault.rtv` is the persistent authenticated encrypted container. While the
application is unlocked, a private mode-`0700` runtime workspace is created under
the system temporary directory and logically organised into certificate-authorities,
server-certificates, client-certificates, RMQTT exports, and general exports. The
runtime workspace is resealed and removed during normal shutdown.

## Vault and authentication

Authentication metadata stores password and recovery verifiers plus wrapped copies
of the same random vault key. Password changes and recovery replace only the password
envelope. Certificate data is not reissued.

The vault seals and authenticates the managed workspace. Backup archives use a
separate passphrase and portable authenticated encrypted format.

Managed file controls use `VaultPathEdit`: the UI shows a logical Certificate
Library reference while services receive the resolved private runtime path. The
Vault Browser enumerates only recognised manifest profiles and files. External
filesystem selection is a separate explicit action.

## Manifests and compatibility

New profiles use versioned JSON manifests. Loaders retain support for legacy profile
names, legacy CA filenames, older schemas, direct-Root profiles, and obsolete preset
metadata without rewriting existing directories.

## Packaging

PyInstaller produces the private executable payload. The Linux release builder adds
current-user install/uninstall scripts, desktop launchers, icons, README, license,
and text documentation. System OpenSSL remains external.

Documentation screenshots are source-only and are not included in the installer.
