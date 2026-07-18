# GitHub Publishing Guide

This guide prepares a reviewed local copy of TLS Certificate Manager for its first
public GitHub release. Commands are intentionally explicit. They do not run
automatically and should be executed only by the repository owner.

## Recommended repository metadata

- **Repository name:** `openssl-tls-certificate-manager-gui-desktop`
- **Display title:** TLS Certificate Manager
- **Description:** Free offline OpenSSL GUI for generating, inspecting, validating,
  and exporting Root CA, Intermediate CA, server, and client TLS certificates.
- **Licence:** MIT
- **Default branch:** `main`
- **Topics:** `tls`, `certificate-manager`, `openssl`, `pki`, `x509`,
  `certificate-authority`, `python`, `pyside6`, `mqtt`, `rmqtt`, `iot`, `linux`,
  `ubuntu`, `security`, `desktop-application`, `open-source`
- **Social preview:** `docs/assets/github-social-preview.png`

## 1. Pre-publication verification

From the project root:

```bash
source .venv/bin/activate
python scripts/check_version.py
python scripts/check_repository_hygiene.py
python scripts/check_docs_links.py
python -m compileall src
python -m ruff check src tests
QT_QPA_PLATFORM=offscreen python -m pytest
```

Review every file that Git would add. Never publish real certificates, private keys,
PKCS#12 files, recovery keys, encrypted backups, vaults, authentication settings,
history, logs, or personal paths.

## 2. Create the empty GitHub repository

In GitHub, select **New repository**, use `openssl-tls-certificate-manager-gui-desktop`, choose **Public**,
and do not initialise it with a README, licence, or `.gitignore`; those files already
exist locally.

## 3. Initialise and review locally

```bash
cd ~/Desktop/tls-manager
git init
git branch -M main
git status --short
```

Confirm ignore rules before staging:

```bash
git check-ignore -v .venv/ packaging/dist/ example.key example.p12
```

Stage, then review the exact publication set:

```bash
git add .
git status --short
git diff --cached --stat
git diff --cached
```

Run a final staged-name check:

```bash
git diff --cached --name-only | grep -Ei '\.(key|p12|pfx|pem|csr|crt|cer|der|rtb|rtv)$' \
  && echo 'STOP: sensitive extension staged' || echo 'Sensitive extension check: PASS'
```

## 4. Commit and push

After reviewing the staged diff:

```bash
git commit -m "Release TLS Certificate Manager v1.0.0"
git remote add origin https://github.com/YOUR-USERNAME/openssl-tls-certificate-manager-gui-desktop.git
git push -u origin main
```

SSH alternative:

```bash
git remote add origin git@github.com:YOUR-USERNAME/openssl-tls-certificate-manager-gui-desktop.git
git push -u origin main
```

## 5. Configure the GitHub repository

1. Add the description and topics listed above.
2. Upload `docs/assets/github-social-preview.png` under **Settings → General → Social preview**.
3. Enable Issues and GitHub Private Vulnerability Reporting.
4. Protect `main`: require a pull request and passing CI checks.
5. Enable Dependabot security updates and dependency-graph alerts.
6. Confirm the MIT licence, README, security policy, issue forms, and contribution
   guide are detected by GitHub.

## 6. Build v1.0.0 release artifacts

```bash
bash packaging/linux/build_linux_release.sh
cd release/installers/linux
sha256sum --check SHA256SUMS.txt
```

Prepared filenames:

- `tls-certificate-manager-linux-x86_64`
- `tls-certificate-manager-v1.0.0.tar.gz`
- `tls-certificate-manager-v1.0.0-source.tar.gz`
- `SHA256SUMS.txt`

GitHub also generates source archives automatically from the tag. Prefer those
GitHub-generated source archives for provenance; the locally generated source archive
is provided for reproducible offline review.

## 7. Tag and publish v1.0.0

Only after CI succeeds on `main`:

```bash
git tag -s v1.0.0 -m "TLS Certificate Manager v1.0.0"
git push origin v1.0.0
```

If signed tags are not configured, use an annotated tag and document that limitation:

```bash
git tag -a v1.0.0 -m "TLS Certificate Manager v1.0.0"
git push origin v1.0.0
```

Create a GitHub Release from tag `v1.0.0`, copy `.github/RELEASE_TEMPLATE.md`, and
attach the Linux installer archive, standalone executable, and `SHA256SUMS.txt`.
Do not attach local vaults, generated certificates, or test output.

## 8. Post-publication checks

- Open the repository while signed out and verify the public README and screenshots.
- Confirm CI succeeded and the release checksums verify on a clean machine.
- Download the release archive, install it as an unprivileged test user, launch it,
  and uninstall while choosing to preserve user data.
- Confirm the security-reporting path works and issue forms show the sensitive-data warning.

If a secret is ever published, remove public access, rotate/revoke the affected
material immediately, and rewrite repository history only with coordinated security
review. Deleting one commit is not sufficient because Git retains history.
