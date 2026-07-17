# TLS Certificate Manager — Ubuntu Installation Guide

This guide covers installation, first launch, updating, and removal of the
Ubuntu x86-64 release. The application operates offline; OpenSSL and required
Ubuntu desktop libraries must already be installed. The per-user installer reports
missing prerequisites but never requests administrator privileges or changes system
packages.

## Supported package

Use:

```text
tls-certificate-manager-v1.0.0.tar.gz
```

This build is intended for 64-bit Ubuntu Linux. It is not a Windows or macOS
installer.

## Install from the graphical desktop

1. Copy `tls-certificate-manager-v1.0.0.tar.gz` and `SHA256SUMS.txt`
   to the target computer.
2. Right-click the archive and select **Extract Here**.
3. Open the extracted folder:

   ```text
   tls-certificate-manager-1.0.0-linux-x86_64
   ```

4. Double-click **Install TLS Certificate Manager.desktop**.
5. If Ubuntu asks whether to trust or launch the file, choose **Allow
   Launching** or **Run as a Program**.
6. Review the installer prompts and confirm installation.
7. If required runtime packages are missing, install the reported packages using
   your trusted administrator or Ubuntu package manager, then retry.
8. After the success message, open **TLS Certificate Manager** from the Ubuntu
   application menu.

If the desktop launcher is not accepted by the file manager, use the terminal
method below.

## Install from a terminal

Open Terminal in the directory containing the downloaded archive:

```bash
sha256sum --check SHA256SUMS.txt --ignore-missing
tar -xzf tls-certificate-manager-v1.0.0.tar.gz
cd tls-certificate-manager-1.0.0-linux-x86_64
chmod +x install.sh
./install.sh
```

The installer:

- checks for OpenSSL and required Ubuntu Qt/X11 runtime libraries;
- reports missing system packages without installing them;
- installs application files for the current user;
- creates the Ubuntu application-menu entry and icon;
- does not require a manual Python environment or `pip` installation.

If OpenSSL or a required Ubuntu runtime library is missing, the installer lists the
missing packages and exits without modifying the system. Install those packages by
your normal trusted process, then rerun `install.sh`.

## First launch

1. Open **TLS Certificate Manager** from the application menu.
2. Create a strong master password.
3. Confirm the master password.
4. Save the generated personal recovery key in a secure location separate from
   the computer.
5. Open **Settings → Recovery** later if you want to configure the optional
   five-question recovery method.

The master password and recovery material protect access to the managed
certificate vault. Losing both the password and all configured recovery methods
can make protected data inaccessible.

## Installation locations

The installer uses per-user Linux locations:

```text
Application executable:
~/.local/lib/rmqtt-tls-manager/tls-certificate-manager

Desktop launcher:
~/.local/share/applications/rmqtt-tls-manager.desktop

Application data and protected vault:
~/.local/share/rmqtt-tls-manager/

Configuration:
~/.config/rmqtt-tls-manager/
```

Application program files do not require a system-wide installation. The installer
does not use `sudo`, `pkexec`, `apt-get`, or any equivalent privileged operation.

## Update an existing installation

1. Close TLS Certificate Manager.
2. Extract the newer release archive.
3. Run its `install.sh`.
4. Confirm the update.

The installer replaces the application program files while preserving the
existing protected vault, authentication configuration, settings, and history.
Create an encrypted backup from **Backup & Restore** before an important update.

## Uninstall

From the extracted release folder, double-click:

```text
Uninstall TLS Certificate Manager.desktop
```

Or use:

```bash
cd tls-certificate-manager-1.0.0-linux-x86_64
chmod +x uninstall.sh
./uninstall.sh
```

The uninstaller asks whether to:

- **Keep data** — remove the application while preserving authentication
  settings and the protected certificate vault; or
- **Remove data** — permanently remove application settings, history, logs,
  authentication data, and the protected certificate vault.

Choose **Remove data** only after creating and verifying an encrypted backup of
anything that must be retained.

## Troubleshooting

### The desktop installer does not open

Run the terminal installation commands shown above. Some Ubuntu file managers
do not launch downloaded `.desktop` files until they are explicitly trusted.

### OpenSSL or runtime installation fails

Install the packages reported by the installer through your organisation's trusted
administrator or Ubuntu package-management process. The TLS Certificate Manager
installer deliberately does not request administrator privileges or modify system
packages.

### The application is not visible in the application menu

Log out and back in, or run:

```bash
update-desktop-database ~/.local/share/applications
```

Then search for **TLS Certificate Manager** again.

### The dock icon is missing

Unpin any old launcher, start the application from the application menu, and pin
the running application again.

### The application cannot be unlocked

Select **Forgot your password?** and use the saved personal recovery key or the
configured five-question recovery method. The application never sends recovery
email and does not use external recovery services.

## Security boundaries

The installer and application do not automatically modify RMQTT, Docker,
certificate consumers, listener configuration, or the RMQTT Admin Dashboard.
Certificate deployment remains a manual administrator-controlled operation.
