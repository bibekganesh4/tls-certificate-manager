# Troubleshooting

## Application does not start

- Confirm the Ubuntu installer completed successfully.
- Start the application from the application menu rather than the packaged payload.
- Confirm OpenSSL is available with `openssl version`.
- Review logs under `~/.local/share/rmqtt-tls-manager/logs/`.

## Application is missing from the menu

Run:

```bash
update-desktop-database ~/.local/share/applications
```

Log out and back in if the desktop environment still caches the old entry.

## Dock icon is missing

Unpin the old launcher, open the application from the application menu, and pin the
running application again.

## Password is rejected

- Confirm keyboard layout and Caps Lock.
- Use **Forgot your password?** with the personal recovery key.
- If configured, answer all five security questions.
- Recovery cannot be performed through email or an external service.

## Password change fails

- Enter the correct current master password.
- Use at least 10 characters.
- Ensure both new-password fields match.
- The new password must differ from the current password.

All fields are cleared after an attempt.

## Generate button is disabled

Complete all required fields. Common causes:

- missing Common Name;
- missing or invalid country code;
- missing CA passphrase;
- passphrase confirmation mismatch;
- no server SAN;
- invalid DNS/IP SAN;
- missing issuing CA profile;
- duplicate managed profile directory.

## OpenSSL is unavailable

The application does not install OpenSSL during normal runtime. Use the Ubuntu
installer package prompt or install OpenSSL through normal system administration.

## CA or key validation fails

- Select files from the same generated profile.
- Enter the correct private-key passphrase.
- Confirm the certificate is a CA and currently valid.
- For an Intermediate CA, select the correct parent Root certificate and key.
- Do not substitute certificate and private-key files.

## Generated profiles cannot be selected in the system file chooser

This is expected after encrypted-vault protection is enabled. Use **Library…** beside
the profile or file field to select managed material through the application-only
Vault Browser. Use **External…** only for files stored outside the vault. To create
an intentional plaintext copy, use **Certificate Library → Download selected
profile(s)** or an export pane.

## Server chain verification fails

For Intermediate issuance, provide:

```text
server.crt
ca.crt           issuing Intermediate CA
root-ca.crt      Root trust anchor
ca-chain.crt     Intermediate then Root
```

The equivalent verification uses the Root as `-CAfile` and Intermediate certificate
material as the untrusted chain. Do not treat the Intermediate as the Root trust
anchor.

## Server SAN test fails

Add at least one valid DNS hostname or IPv4/IPv6 address. Common Name does not replace
SAN verification.

## PKCS#12 was not created

- Enable **Generate PKCS#12 bundle** before generation.
- Enter and confirm the PKCS#12 export passphrase.
- Confirm OpenSSL completed successfully.
- Check the profile manifest and Certificate Library for `client.p12`.

## Export reports cross-device link error

Use the current application build. Export staging is created on the destination
filesystem so atomic publication does not cross mount boundaries.

## Export target already exists

The application does not silently overwrite or create `-copy` directories. Choose a
different destination, remove an obsolete bundle explicitly, or use a supported
confirmed overwrite workflow.

## Backup restore fails

- Verify the selected file is a TLS Certificate Manager `.rtb` backup.
- Enter the exact backup passphrase.
- Ensure sufficient free space.
- Resolve profile-name conflicts; restore does not overwrite existing profiles.
- A lost backup passphrase cannot be recovered.

## History is corrupt

Startup continues with a safe empty history and preserves a corrupt backup where
possible. Certificate Library and Overview inventory do not depend on History.

## Certificate counts are unexpected

Overview reads valid managed profile manifests from Certificate Library. Clearing
History does not delete certificates. Refresh Certificate Library and verify the
managed profile directories and manifests.

## Split-screen layout is too wide

Use a current build. Pages wrap form rows and bound dropdown popups at narrow window
widths. If desktop scaling is unusually high, maximize the app for dense workflows
such as Settings or Certificate Inspector.

## Where to get diagnostic information

- Application logs: `~/.local/share/rmqtt-tls-manager/logs/`
- History: `~/.local/share/rmqtt-tls-manager/history.json`
- Configuration: `~/.config/rmqtt-tls-manager/`
- Encrypted vault container: `~/.local/share/rmqtt-tls-manager/vault/managed-vault.rtv`

Do not paste private keys, passphrases, recovery keys, or backup passphrases into bug
reports.
